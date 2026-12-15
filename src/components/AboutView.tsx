export function AboutView() {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 bg-gradient-to-b from-zinc-900/55 to-black border border-white/10 rounded-xl p-6">
          <h2 className="font-display text-lg font-semibold text-white mb-3">
            Project Overview
          </h2>
          <p className="text-sm text-zinc-300 leading-relaxed mb-3">
            The <strong className="text-white">AI-Based Phishing URL Detection System</strong> is a B.Tech Computer Science mini project combining static URL lexical feature extraction, Random Forest classification, and SQLite audit logging inside a cybersecurity monitoring interface.
          </p>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Every submitted URL is analyzed strictly as text across 20 structural attributes—such as hostname length, subdomain depth, IP-address usage, suspicious keywords, URL shortener detection, '@' obfuscation, and digit ratio—without ever visiting, resolving, or executing the target URL.
          </p>
        </div>

        <div className="lg:col-span-5 bg-zinc-950/90 border border-white/10 rounded-xl p-6">
          <h2 className="font-display text-lg font-semibold text-white mb-3">
            Security & Integrity Guarantees
          </h2>
          <ul className="list-disc pl-5 space-y-2 text-sm text-zinc-400">
            <li>Never guarantees that any website is safe.</li>
            <li>Never opens, fetches, or executes submitted URLs.</li>
            <li>Uses parameterized SQLite queries and CSRF protection.</li>
            <li>Stores only manually submitted user scans—never dummy or sample records.</li>
          </ul>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
          <h3 className="font-display text-sm font-semibold text-white mb-1">
            Backend & Storage
          </h3>
          <p className="text-sm text-zinc-400">
            Python 3.11+, Flask, SQLite (<code className="font-mono-tabular text-zinc-200">sqlite3</code>)
          </p>
        </div>
        <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
          <h3 className="font-display text-sm font-semibold text-white mb-1">
            Machine Learning
          </h3>
          <p className="text-sm text-zinc-400">
            Scikit-learn Random Forest, Pandas, NumPy, Joblib
          </p>
        </div>
        <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
          <h3 className="font-display text-sm font-semibold text-white mb-1">
            Frontend & Charts
          </h3>
          <p className="text-sm text-zinc-400">
            HTML5, CSS3, Bootstrap 5, JavaScript, Chart.js
          </p>
        </div>
      </div>

      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
        <h2 className="font-display text-base font-semibold text-white mb-3">
          Windows VS Code Execution Guide (Standalone Flask Project)
        </h2>
        <div className="rounded-lg border border-white/10 bg-black p-4 font-mono-tabular text-xs text-zinc-300 space-y-1.5 overflow-x-auto">
          <div>cd AI_Phishing_Detector</div>
          <div>python -m venv venv</div>
          <div>venv\Scripts\Activate.ps1</div>
          <div>pip install -r requirements.txt</div>
          <div>python train_model.py  # or python train_model.py --demo</div>
          <div>python -c &quot;from database import init_db; init_db()&quot;</div>
          <div>python app.py</div>
        </div>
      </div>
    </div>
  );
}
