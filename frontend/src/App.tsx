import { useState } from "react";

type Finding = {
  cve_id: string;
  package: string;
  installed_version: string;
  severity: string;
  reachability: string;
  first_patched_version: string | null;
  summary: string;
  evidence: string[];
};

type Fix = { package: string; from_version: string; to_version: string; diff: string; pr_title: string; pr_body: string };

type Scan = {
  scan_id: string;
  target: string;
  candidates: number;
  confirmed: number;
  filtered: number;
  live: boolean;
  findings: Finding[];
  fixes: Fix[];
  cost: { cost_usd: number; model: string; price_table_checked: string };
};

export default function App() {
  const [target, setTarget] = useState("data/samples/sample-python-repo");
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function runScan() {
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/v1/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target }),
      });
      if (!res.ok) throw new Error(`Scan failed: ${res.status}`);
      setScan(await res.json());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{ fontFamily: "system-ui, sans-serif", maxWidth: 900, margin: "0 auto", padding: 24 }}>
      <h1>PatchBudget</h1>
      <p>Scan a repo against live CVE feeds. Only vulnerabilities your code actually reaches are confirmed.</p>
      <div>
        <input value={target} onChange={(e) => setTarget(e.target.value)} style={{ width: 420 }} aria-label="Target path" />
        <button onClick={runScan} disabled={loading} style={{ marginLeft: 8 }}>
          {loading ? "Scanning..." : "Scan"}
        </button>
        <button onClick={() => setTarget("data/samples/sample-python-repo")} style={{ marginLeft: 8 }}>
          Sample Python repo
        </button>
        <button onClick={() => setTarget("data/samples/sample-js-repo")} style={{ marginLeft: 8 }}>
          Sample JS repo
        </button>
      </div>
      {error && <p style={{ color: "red" }}>{error}</p>}
      {scan && (
        <div>
          <h2>{scan.scan_id}</h2>
          <p>
            Candidates: {scan.candidates} | Confirmed reachable: {scan.confirmed} | Filtered as false positives:{" "}
            {scan.filtered} | Live data: {scan.live ? "yes" : "no"}
          </p>
          <p>
            Fix cost estimate: ${scan.cost.cost_usd.toFixed(6)} ({scan.cost.model}, prices checked{" "}
            {scan.cost.price_table_checked})
          </p>
          <table style={{ borderCollapse: "collapse", width: "100%" }}>
            <thead>
              <tr>
                <th style={{ border: "1px solid #ccc", padding: 6 }}>CVE</th>
                <th style={{ border: "1px solid #ccc", padding: 6 }}>Package</th>
                <th style={{ border: "1px solid #ccc", padding: 6 }}>Severity</th>
                <th style={{ border: "1px solid #ccc", padding: 6 }}>Reachability</th>
                <th style={{ border: "1px solid #ccc", padding: 6 }}>Fix to</th>
              </tr>
            </thead>
            <tbody>
              {scan.findings.map((f) => (
                <tr key={f.cve_id + f.package}>
                  <td style={{ border: "1px solid #ccc", padding: 6 }}>{f.cve_id}</td>
                  <td style={{ border: "1px solid #ccc", padding: 6 }}>
                    {f.package} {f.installed_version}
                  </td>
                  <td style={{ border: "1px solid #ccc", padding: 6 }}>{f.severity}</td>
                  <td style={{ border: "1px solid #ccc", padding: 6 }}>{f.reachability}</td>
                  <td style={{ border: "1px solid #ccc", padding: 6 }}>{f.first_patched_version || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {scan.findings.map((f) => (
            <div key={f.cve_id + f.package + "-detail"}>
              <h3>{f.cve_id}</h3>
              <p>{f.summary}</p>
              <ul>
                {f.evidence.map((e) => (
                  <li key={e}>{e}</li>
                ))}
              </ul>
            </div>
          ))}
          {scan.fixes.map((fix) => (
            <div key={fix.package}>
              <h3>{fix.pr_title}</h3>
              <pre style={{ background: "#f4f4f4", padding: 12, overflow: "auto" }}>{fix.diff}</pre>
              <button
                onClick={() => {
                  void navigator.clipboard.writeText(fix.pr_body);
                }}
              >
                Copy PR body
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
