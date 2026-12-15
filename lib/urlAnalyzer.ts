import fs from 'node:fs';
import { isIP } from 'node:net';
import path from 'node:path';

export const FEATURE_NAMES: readonly string[] = [
  'url_length',
  'hostname_length',
  'num_dots',
  'num_hyphens',
  'num_underscores',
  'num_slashes',
  'num_question_marks',
  'num_equals',
  'num_special_chars',
  'has_https',
  'uses_ip_address',
  'num_subdomains',
  'path_length',
  'suspicious_keyword_count',
  'is_shortened_url',
  'has_at_symbol',
  'has_port_number',
  'digit_count',
  'digit_ratio',
  'unusual_pattern_count',
];

const MAX_URL_LENGTH = 2048;
const PHISHING_THRESHOLD = 50.0;
const MODEL_VERSION = '1.0.0';

const SUSPICIOUS_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'update',
  'secure',
  'account',
  'banking',
  'confirm',
  'password',
  'credential',
  'wallet',
  'paypal',
  'support',
  'urgent',
  'suspend',
  'unlock',
  'billing',
  'invoice',
  'webscr',
  'auth',
  'recover',
  'security',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'adf.ly',
  'bit.do',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'rebrand.ly',
  'clck.ru',
]);

const HIGH_RISK_EXTENSIONS = ['.exe', '.zip', '.scr', '.apk', '.bat', '.cmd', '.ps1', '.vbs'];

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.in',
  'ac.in',
  'gov.in',
  'nic.in',
  'org.in',
  'edu.in',
  'res.in',
  'co.jp',
  'ne.jp',
  'com.br',
  'com.cn',
]);

const HOSTNAME_LABEL_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const CONTROL_OR_WHITESPACE_RE = /[\s\x00-\x1f\x7f]/;
const HEX_ENCODING_RE = /%[0-9a-fA-F]{2}/;

export interface ParsedUrlInfo {
  normalized_url: string;
  protocol: string;
  hostname: string;
  domain: string;
  path: string;
  query: string;
  netloc: string;
  has_port: boolean;
}

export interface FeatureDetail {
  key: string;
  name: string;
  value: string | number;
  explanation: string;
  status: 'Suspicious Indicator Detected' | 'Informational' | 'Nominal';
}

export interface SuspiciousIndicator {
  indicator_name: string;
  detected_value: string;
  status: string;
  explanation: string;
  security_relevance: string;
}

export interface AnalysisOutput {
  parsed_info: ParsedUrlInfo;
  feature_values: Record<string, number>;
  feature_vector: number[];
  feature_details: FeatureDetail[];
  suspicious_indicators: SuspiciousIndicator[];
  risk_score: number;
  prediction: 'Potentially Phishing' | 'Lower Risk';
  model_probability: number | null;
  model_name: string;
  model_version: string;
  analysis_method: 'Random Forest' | 'Heuristic Analysis';
}

function isIpLiteral(hostname: string): boolean {
  if (!hostname) return false;
  const cleaned = hostname.replace(/^\[|\]$/g, '');
  return isIP(cleaned) !== 0;
}

function extractRegistrableDomain(hostname: string): { domain: string; subdomains: number } {
  if (!hostname) return { domain: '', subdomains: 0 };
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (isIpLiteral(host)) {
    return { domain: host, subdomains: 0 };
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 1) {
    return { domain: host, subdomains: 0 };
  }
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return {
      domain: parts.slice(-3).join('.'),
      subdomains: Math.max(0, parts.length - 3),
    };
  }
  return {
    domain: parts.slice(-2).join('.'),
    subdomains: Math.max(0, parts.length - 2),
  };
}

export function validateAndNormalizeUrl(rawUrl: unknown): {
  valid: boolean;
  error: string;
  parsed: ParsedUrlInfo | null;
} {
  if (typeof rawUrl !== 'string') {
    return { valid: false, error: 'URL input must be text.', parsed: null };
  }

  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, error: 'Please enter a URL to analyze.', parsed: null };
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return {
      valid: false,
      error: `URL exceeds maximum allowed length of ${MAX_URL_LENGTH} characters.`,
      parsed: null,
    };
  }

  if (CONTROL_OR_WHITESPACE_RE.test(trimmed)) {
    return {
      valid: false,
      error: 'URLs must not contain spaces or control characters.',
      parsed: null,
    };
  }

  if (trimmed.startsWith('//')) {
    return {
      valid: false,
      error: 'Missing protocol scheme. Please enter a valid HTTP or HTTPS URL (e.g., https://example.com).',
      parsed: null,
    };
  }

  let candidate = trimmed;
  if (!trimmed.includes('://')) {
    // Reject explicit pseudo-schemes like javascript:, data:, vbscript:, ftp:, mailto:, file:
    const hasSchemePrefix = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const looksLikeHostPort = /^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/.test(trimmed);
    if (hasSchemePrefix && !looksLikeHostPort) {
      return {
        valid: false,
        error: 'Unsupported URL scheme. Only HTTP and HTTPS web URLs are supported.',
        parsed: null,
      };
    }
    candidate = `https://${trimmed}`;
  } else {
    const schemePart = trimmed.split('://', 1)[0].toLowerCase();
    if (schemePart !== 'http' && schemePart !== 'https') {
      return {
        valid: false,
        error: `Unsupported URL scheme '${schemePart}'. Only http:// and https:// URLs are supported.`,
        parsed: null,
      };
    }
    // Normalize scheme casing (e.g. HTTPS:// -> https://)
    candidate = `${schemePart}://${trimmed.slice(trimmed.indexOf('://') + 3)}`;
  }

  let urlObj: URL;
  try {
    urlObj = new URL(candidate);
  } catch {
    return {
      valid: false,
      error: 'Malformed URL format. Please enter a valid domain or web address (e.g., https://example.com).',
      parsed: null,
    };
  }

  const scheme = urlObj.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return {
      valid: false,
      error: `Unsupported URL scheme '${scheme}'. Only http:// and https:// URLs are supported.`,
      parsed: null,
    };
  }

  const hostname = (urlObj.hostname || '').toLowerCase().trim();
  if (!hostname) {
    return {
      valid: false,
      error: 'Missing domain or hostname in URL.',
      parsed: null,
    };
  }

  if (!isIpLiteral(hostname)) {
    if (!hostname.includes('.') || hostname.startsWith('.') || hostname.endsWith('.') || hostname.includes('..')) {
      return {
        valid: false,
        error: 'Hostname must include a valid public domain name (e.g., example.com).',
        parsed: null,
      };
    }
    const labels = hostname.split('.');
    if (labels.some((label) => !HOSTNAME_LABEL_RE.test(label))) {
      return {
        valid: false,
        error: 'Hostname contains invalid characters.',
        parsed: null,
      };
    }
    const tld = labels[labels.length - 1];
    if (tld.length < 2 || /^\d+$/.test(tld)) {
      return {
        valid: false,
        error: 'Top-level domain is invalid.',
        parsed: null,
      };
    }
  }

  if (urlObj.host.includes('@') && !urlObj.host.split('@').pop()) {
    return {
      valid: false,
      error: "Missing destination host after '@' symbol.",
      parsed: null,
    };
  }

  const { domain } = extractRegistrableDomain(hostname);

  return {
    valid: true,
    error: '',
    parsed: {
      normalized_url: candidate,
      protocol: scheme.toUpperCase(),
      hostname,
      domain,
      path: urlObj.pathname || '',
      query: urlObj.search ? urlObj.search.slice(1) : '',
      netloc: urlObj.host,
      has_port: urlObj.port !== '',
    },
  };
}

export function extractUrlFeatures(parsed: ParsedUrlInfo): {
  featureValues: Record<string, number>;
  featureVector: number[];
  featureDetails: FeatureDetail[];
  suspiciousIndicators: SuspiciousIndicator[];
} {
  const url = parsed.normalized_url;
  const hostname = parsed.hostname;
  const domain = parsed.domain;
  const pathStr = parsed.path;
  const protocol = parsed.protocol;

  const url_length = url.length;
  const hostname_length = hostname.length;
  const num_dots = (url.match(/\./g) || []).length;
  const num_hyphens = (url.match(/-/g) || []).length;
  const num_underscores = (url.match(/_/g) || []).length;
  const num_slashes = (url.match(/\//g) || []).length;
  const num_question_marks = (url.match(/\?/g) || []).length;
  const num_equals = (url.match(/=/g) || []).length;

  const specialCharSet = new Set('@?-=.#%+$!*,&~;');
  let num_special_chars = 0;
  let digit_count = 0;
  for (const ch of url) {
    if (specialCharSet.has(ch)) num_special_chars += 1;
    if (ch >= '0' && ch <= '9') digit_count += 1;
  }

  const has_https = protocol === 'HTTPS' ? 1 : 0;
  const uses_ip_address = isIpLiteral(hostname) ? 1 : 0;
  const { subdomains: num_subdomains } = extractRegistrableDomain(hostname);
  const path_length = pathStr.length;

  const loweredUrl = url.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => loweredUrl.includes(kw));
  const suspicious_keyword_count = matchedKeywords.length;

  const is_shortened_url = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(domain) ? 1 : 0;
  const has_at_symbol = url.includes('@') ? 1 : 0;
  const has_port_number = parsed.has_port ? 1 : 0;
  const digit_ratio = url_length > 0 ? Number((digit_count / url_length).toFixed(4)) : 0;

  const unusualReasons: string[] = [];
  const afterScheme = url.includes('://') ? url.split('://', 2)[1] : url;
  if (afterScheme.includes('//')) {
    unusualReasons.push("Double slash ('//') redirect pattern in URL path");
  }
  if (hostname.includes('xn--')) {
    unusualReasons.push("Punycode ('xn--') internationalized domain encoding");
  }
  if (HEX_ENCODING_RE.test(url)) {
    unusualReasons.push('Percent/hex-encoded characters in URL');
  }
  if ((hostname.match(/-/g) || []).length >= 3) {
    unusualReasons.push('Multiple hyphens in hostname (potential brand spoofing)');
  }
  if (hostname_length > 50) {
    unusualReasons.push('Unusually long hostname (> 50 characters)');
  }
  if (HIGH_RISK_EXTENSIONS.some((ext) => pathStr.toLowerCase().endsWith(ext))) {
    unusualReasons.push('Executable or archive file extension in URL path');
  }
  const subdomainPrefix =
    domain && hostname.endsWith(domain)
      ? hostname.slice(0, hostname.length - domain.length).replace(/\.$/, '')
      : '';
  if (
    subdomainPrefix &&
    ['paypal', 'google', 'microsoft', 'apple', 'amazon', 'bank', 'login', 'secure'].some((kw) =>
      subdomainPrefix.includes(kw)
    )
  ) {
    unusualReasons.push('Trusted brand or security keyword placed inside subdomain');
  }

  const unusual_pattern_count = unusualReasons.length;

  const featureValues: Record<string, number> = {
    url_length,
    hostname_length,
    num_dots,
    num_hyphens,
    num_underscores,
    num_slashes,
    num_question_marks,
    num_equals,
    num_special_chars,
    has_https,
    uses_ip_address,
    num_subdomains,
    path_length,
    suspicious_keyword_count,
    is_shortened_url,
    has_at_symbol,
    has_port_number,
    digit_count,
    digit_ratio,
    unusual_pattern_count,
  };

  const featureVector = FEATURE_NAMES.map((name) => Number(featureValues[name]));

  const featureDetails: FeatureDetail[] = [
    {
      key: 'url_length',
      name: 'URL Length',
      value: url_length,
      explanation:
        'Total character count of the submitted URL. Phishing URLs frequently exceed 75 characters to hide deceptive paths.',
      status: url_length > 75 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'hostname_length',
      name: 'Hostname Length',
      value: hostname_length,
      explanation:
        'Length of the domain and subdomain string. Attackers often pad hostnames to mimic legitimate organizations.',
      status: hostname_length > 35 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_dots',
      name: 'Number of Dots',
      value: num_dots,
      explanation:
        "Count of '.' characters across the URL. Excess dots often indicate deep subdomain nesting.",
      status: num_dots > 4 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_hyphens',
      name: 'Number of Hyphens',
      value: num_hyphens,
      explanation:
        "Count of '-' characters. Hyphens are commonly inserted to create lookalike domains (e.g., secure-bank-login.com).",
      status: num_hyphens >= 3 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_underscores',
      name: 'Number of Underscores',
      value: num_underscores,
      explanation: "Count of '_' characters, often seen in obfuscated query strings or long tracking paths.",
      status: num_underscores >= 2 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_slashes',
      name: 'Number of Slashes',
      value: num_slashes,
      explanation: "Count of '/' path separators. Deep folder hierarchies can obscure malicious payloads.",
      status: num_slashes > 6 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_question_marks',
      name: 'Number of Question Marks',
      value: num_question_marks,
      explanation: "Count of '?' query delimiters. Multiple question marks can indicate chained redirects.",
      status: num_question_marks > 1 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_equals',
      name: 'Number of Equals Symbols',
      value: num_equals,
      explanation: "Count of '=' parameter assignments in the query string.",
      status: num_equals > 3 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_special_chars',
      name: 'Number of Special Characters',
      value: num_special_chars,
      explanation: 'Combined count of punctuation and special symbols used in URL obfuscation.',
      status: num_special_chars > 14 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'has_https',
      name: 'HTTPS Presence',
      value: has_https ? 'Yes (HTTPS)' : 'No (HTTP)',
      explanation:
        'Indicates transport protocol only. IMPORTANT: HTTPS encryption does NOT prove that a website is legitimate or safe.',
      status: has_https ? 'Informational' : 'Suspicious Indicator Detected',
    },
    {
      key: 'uses_ip_address',
      name: 'IP Address Usage',
      value: uses_ip_address ? 'Yes' : 'No',
      explanation: 'Checks whether the host uses a raw numeric IP address instead of a registered domain name.',
      status: uses_ip_address ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'num_subdomains',
      name: 'Number of Subdomains',
      value: num_subdomains,
      explanation:
        'Number of subdomain levels preceding the registrable domain. Excess subdomains often disguise real ownership.',
      status: num_subdomains >= 3 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'path_length',
      name: 'URL Path Length',
      value: path_length,
      explanation: 'Character length of the path component after the domain name.',
      status: path_length > 45 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'suspicious_keyword_count',
      name: 'Suspicious Keyword Presence',
      value: matchedKeywords.length
        ? `${suspicious_keyword_count} (${matchedKeywords.join(', ')})`
        : '0 (None)',
      explanation: 'Matches high-frequency social engineering terms (e.g., login, verify, banking, urgent, password).',
      status: suspicious_keyword_count >= 1 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'is_shortened_url',
      name: 'URL Shortening Indicator',
      value: is_shortened_url ? 'Yes' : 'No',
      explanation:
        'Checks if the domain belongs to a public link-shortening service that hides the final destination URL.',
      status: is_shortened_url ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'has_at_symbol',
      name: "'@' Symbol Presence",
      value: has_at_symbol ? 'Yes' : 'No',
      explanation: "In URLs, text before '@' is treated as userinfo while the browser navigates to the host after '@'.",
      status: has_at_symbol ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'has_port_number',
      name: 'Port Number Presence',
      value: has_port_number ? 'Yes' : 'No',
      explanation: 'Checks whether a non-default explicit port number is embedded in the URL authority.',
      status: has_port_number ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'digit_count',
      name: 'Digit Count',
      value: digit_count,
      explanation: 'Total number of numeric digits present across the URL.',
      status: digit_count > 12 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'digit_ratio',
      name: 'Digit Ratio',
      value: digit_ratio,
      explanation: 'Proportion of digits relative to total URL length. High ratios often appear in generated phishing links.',
      status: digit_ratio > 0.2 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
    {
      key: 'unusual_pattern_count',
      name: 'Unusual URL Patterns',
      value: unusualReasons.length
        ? `${unusual_pattern_count} (${unusualReasons.join('; ')})`
        : '0 (None)',
      explanation:
        "Detects punycode domains, hex encoding, embedded '//' redirects, suspicious subdomain impersonation, or executable paths.",
      status: unusual_pattern_count >= 1 ? 'Suspicious Indicator Detected' : 'Nominal',
    },
  ];

  const relevanceMap: Record<string, string> = {
    has_https: 'Lack of HTTPS leaves traffic unencrypted; however, presence of HTTPS never guarantees legitimacy.',
    uses_ip_address:
      'Raw IP hosts bypass domain reputation checks and are heavily associated with temporary phishing servers.',
    has_at_symbol: "Browsers ignore credentials before '@' and load the domain after it, deceiving users.",
    is_shortened_url: 'Shorteners conceal the true landing domain until redirection occurs.',
    suspicious_keyword_count: 'Social engineering keywords urge users to log in, verify accounts, or submit credentials.',
    unusual_pattern_count: 'Structural anomalies like punycode or redirect slashes often mask spoofed destinations.',
    num_subdomains: 'Attackers place trusted brand names in subdomains under unrelated registrable domains.',
  };

  const suspiciousIndicators: SuspiciousIndicator[] = featureDetails
    .filter((item) => item.status === 'Suspicious Indicator Detected')
    .map((item) => ({
      indicator_name: item.name,
      detected_value: String(item.value),
      status: 'Suspicious Indicator Detected',
      explanation: item.explanation,
      security_relevance:
        relevanceMap[item.key] ||
        'Elevated structural metric frequently observed in deceptive or obfuscated URLs.',
    }));

  return {
    featureValues,
    featureVector,
    featureDetails,
    suspiciousIndicators,
  };
}

export function computeHeuristicStructuralScore(featureValues: Record<string, number>): number {
  let score = 0;
  if (featureValues.uses_ip_address) score += 24;
  if (featureValues.has_at_symbol) score += 22;
  if (featureValues.is_shortened_url) score += 14;
  score += Math.min(24, featureValues.unusual_pattern_count * 12);
  score += Math.min(24, featureValues.suspicious_keyword_count * 8);
  if (!featureValues.has_https) score += 8;
  if (featureValues.has_port_number) score += 10;
  if (featureValues.num_subdomains >= 3) score += 10;
  if (featureValues.url_length > 75) score += 8;
  if (featureValues.num_hyphens >= 3) score += 8;
  if (featureValues.digit_ratio > 0.2) score += 8;
  return Number(Math.min(100, score).toFixed(1));
}

interface ExportedTreeNode {
  feature_index: number;
  threshold: number;
  left: number;
  right: number;
  prob_phishing?: number;
}

interface ExportedRandomForest {
  feature_names: string[];
  model_name: string;
  model_version?: string;
  demonstration_mode?: boolean;
  trees: ExportedTreeNode[][];
}

function tryPredictRandomForest(
  featureVector: number[],
  modelDir: string
): { probability: number; modelName: string; modelVersion: string } | null {
  const treesPath = path.join(modelDir, 'phishing_model_trees.json');
  if (!fs.existsSync(treesPath)) {
    return null;
  }

  try {
    const raw = fs.readFileSync(treesPath, 'utf-8');
    const bundle = JSON.parse(raw) as ExportedRandomForest;
    if (
      !Array.isArray(bundle.feature_names) ||
      bundle.feature_names.length !== FEATURE_NAMES.length ||
      bundle.feature_names.some((name, idx) => name !== FEATURE_NAMES[idx]) ||
      !Array.isArray(bundle.trees) ||
      bundle.trees.length === 0
    ) {
      return null;
    }

    let probSum = 0;
    for (const nodes of bundle.trees) {
      let idx = 0;
      let steps = 0;
      while (idx >= 0 && idx < nodes.length && steps < 512) {
        const node = nodes[idx];
        if (node.feature_index < 0 || node.left < 0 || node.right < 0) {
          probSum += Number(node.prob_phishing ?? 0);
          break;
        }
        idx = featureVector[node.feature_index] <= node.threshold ? node.left : node.right;
        steps += 1;
      }
    }

    const probability = Number((probSum / bundle.trees.length).toFixed(4));
    return {
      probability,
      modelName: bundle.model_name || 'Random Forest Classifier',
      modelVersion: bundle.model_version || MODEL_VERSION,
    };
  } catch {
    return null;
  }
}

export function analyzeUrl(parsed: ParsedUrlInfo, modelDir: string): AnalysisOutput {
  const { featureValues, featureVector, featureDetails, suspiciousIndicators } =
    extractUrlFeatures(parsed);

  const structuralScore = computeHeuristicStructuralScore(featureValues);
  const rfPrediction = tryPredictRandomForest(featureVector, modelDir);

  if (rfPrediction) {
    const combined = 0.7 * (rfPrediction.probability * 100) + 0.3 * structuralScore;
    const risk_score = Number(Math.min(100, Math.max(0, combined)).toFixed(1));
    const prediction: 'Potentially Phishing' | 'Lower Risk' =
      rfPrediction.probability >= 0.5 || risk_score >= PHISHING_THRESHOLD
        ? 'Potentially Phishing'
        : 'Lower Risk';

    return {
      parsed_info: parsed,
      feature_values: featureValues,
      feature_vector: featureVector,
      feature_details: featureDetails,
      suspicious_indicators: suspiciousIndicators,
      risk_score,
      prediction,
      model_probability: rfPrediction.probability,
      model_name: rfPrediction.modelName,
      model_version: rfPrediction.modelVersion,
      analysis_method: 'Random Forest',
    };
  }

  const prediction: 'Potentially Phishing' | 'Lower Risk' =
    structuralScore >= PHISHING_THRESHOLD ? 'Potentially Phishing' : 'Lower Risk';

  return {
    parsed_info: parsed,
    feature_values: featureValues,
    feature_vector: featureVector,
    feature_details: featureDetails,
    suspicious_indicators: suspiciousIndicators,
    risk_score: structuralScore,
    prediction,
    model_probability: null,
    model_name: 'Local Heuristic Structural Engine (Heuristic Analysis)',
    model_version: MODEL_VERSION,
    analysis_method: 'Heuristic Analysis',
  };
}
