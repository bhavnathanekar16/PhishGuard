import { useEffect, useState } from "react";
import axios from "axios";

import {
  ShieldCheck,
  ShieldAlert,
  Search,
  Loader2,
  AlertTriangle,
  CheckCircle,
  XCircle,
  History,
  Trash2,
  BarChart3,
  Activity,
  Shield
} from "lucide-react";

import "./App.css";

const API_URL = "http://127.0.0.1:5000";


function getRiskClass(riskLevel) {
  switch (riskLevel) {
    case "LOW RISK":
      return "risk-low";

    case "MEDIUM RISK":
      return "risk-medium";

    case "HIGH RISK":
      return "risk-high";

    case "CRITICAL RISK":
      return "risk-critical";

    default:
      return "";
  }
}


function getRiskIcon(riskLevel) {
  switch (riskLevel) {
    case "LOW RISK":
      return <ShieldCheck size={32} />;

    case "MEDIUM RISK":
      return <AlertTriangle size={32} />;

    case "HIGH RISK":
      return <ShieldAlert size={32} />;

    case "CRITICAL RISK":
      return <XCircle size={32} />;

    default:
      return <Shield size={32} />;
  }
}


function getRiskMeterLabel(score) {
  if (score < 30) {
    return "Low";
  }

  if (score < 60) {
    return "Medium";
  }

  if (score < 80) {
    return "High";
  }

  return "Critical";
}


function App() {
  const [url, setUrl] = useState("");

  const [result, setResult] = useState(null);

  const [history, setHistory] = useState([]);

  const [stats, setStats] = useState({
    total_scans: 0,
    low_risk: 0,
    medium_risk: 0,
    high_risk: 0,
    critical_risk: 0,
    average_risk_score: 0
  });

  const [loading, setLoading] = useState(false);

  const [historyLoading, setHistoryLoading] = useState(false);

  const [statsLoading, setStatsLoading] = useState(false);

  const [error, setError] = useState("");

  const [historyError, setHistoryError] = useState("");

  const [statsError, setStatsError] = useState("");


  // ==========================================================
  // LOAD HISTORY
  // ==========================================================

  const loadHistory = async () => {
    try {
      setHistoryLoading(true);
      setHistoryError("");

      const response = await axios.get(
        `${API_URL}/api/history`
      );

      setHistory(
        response.data.history || []
      );

    } catch (err) {
      console.error(
        "History loading error:",
        err
      );

      setHistoryError(
        "Unable to load scan history."
      );

    } finally {
      setHistoryLoading(false);
    }
  };


  // ==========================================================
  // LOAD DASHBOARD STATS
  // ==========================================================

  const loadStats = async () => {
    try {
      setStatsLoading(true);
      setStatsError("");

      const response = await axios.get(
        `${API_URL}/api/dashboard-stats`
      );

      setStats(
        response.data.stats || {
          total_scans: 0,
          low_risk: 0,
          medium_risk: 0,
          high_risk: 0,
          critical_risk: 0,
          average_risk_score: 0
        }
      );

    } catch (err) {
      console.error(
        "Stats loading error:",
        err
      );

      setStatsError(
        "Unable to load dashboard statistics."
      );

    } finally {
      setStatsLoading(false);
    }
  };


  // ==========================================================
  // LOAD DASHBOARD DATA
  // ==========================================================

  const loadDashboardData = async () => {
    await Promise.all([
      loadHistory(),
      loadStats()
    ]);
  };


  // ==========================================================
  // INITIAL LOAD
  // ==========================================================

  useEffect(() => {
    loadDashboardData();
  }, []);


  // ==========================================================
  // SCAN URL
  // ==========================================================

  const scanUrl = async (event) => {
    event.preventDefault();

    const trimmedUrl = url.trim();

    // Empty input validation
    if (!trimmedUrl) {
      setError("Please enter a URL.");
      return;
    }

    // URL format validation
    try {
      const urlToValidate =
        trimmedUrl.startsWith("http://") ||
        trimmedUrl.startsWith("https://")
          ? trimmedUrl
          : `https://${trimmedUrl}`;

      const parsedUrl = new URL(
        urlToValidate
      );

      if (
        !parsedUrl.hostname ||
        !parsedUrl.hostname.includes(".")
      ) {
        setError("Please enter a valid URL.");
        return;
      }

    } catch {
      setError("Please enter a valid URL.");
      return;
    }

    try {
      setLoading(true);
      setError("");

      const response = await axios.post(
        `${API_URL}/api/scan`,
        {
          url: trimmedUrl
        }
      );

      setResult(
        response.data.result
      );

      await loadDashboardData();

    } catch (err) {
      console.error(
        "Scan error:",
        err
      );

      if (
        err.response &&
        err.response.data &&
        err.response.data.message
      ) {
        setError(
          err.response.data.message
        );

      } else {
        setError(
          "Unable to analyze the URL. Make sure the backend server is running."
        );
      }

    } finally {
      setLoading(false);
    }
  };


  // ==========================================================
  // CLEAR HISTORY
  // ==========================================================

  const clearHistory = async () => {
    try {
      await axios.delete(
        `${API_URL}/api/history`
      );

      setHistory([]);

      await loadStats();

    } catch (err) {
      console.error(
        "Clear history error:",
        err
      );

      setHistoryError(
        "Unable to clear scan history."
      );
    }
  };


  // ==========================================================
  // RESULT VALUES
  // ==========================================================

  const riskScore = result
    ? Math.max(
        0,
        Math.min(
          100,
          Number(result.risk_score || 0)
        )
      )
    : 0;


  const riskMeterLabel =
    getRiskMeterLabel(riskScore);


  const riskClass = result
    ? getRiskClass(
        result.risk_level
      )
    : "";


  // ==========================================================
  // RENDER
  // ==========================================================

  return (
    <div className="app">

      {/* HEADER */}

      <header className="header">

        <div className="container header-content">

          <div className="brand">

            <div className="brand-icon">
              <Shield size={24} />
            </div>

            <div>

              <h1>
                PhishGuard
              </h1>

              <p>
                AI-Powered URL Security Analyzer
              </p>

            </div>

          </div>

        </div>

      </header>


      {/* MAIN */}

      <main className="container">

        {/* HERO */}

        <section className="hero">

          <div className="hero-icon">
            <ShieldCheck size={40} />
          </div>

          <h2>
            Check if a URL is Safe
          </h2>

          <p>
            Analyze suspicious links using machine learning
            and security-based URL analysis.
          </p>

        </section>


        {/* SECURITY OVERVIEW */}

        <section className="overview-section">

          <div className="section-heading">

            <div>

              <h3>
                Security Overview
              </h3>

              <p>
                Your PhishGuard scanning activity
              </p>

            </div>

            <BarChart3 size={22} />

          </div>


          <div className="stats-grid">

            <div className="stat-card">

              <div className="stat-icon">
                <Activity size={22} />
              </div>

              <div>

                <span>
                  Total Scans
                </span>

                <strong>
                  {statsLoading
                    ? "..."
                    : stats.total_scans}
                </strong>

              </div>

            </div>


            <div className="stat-card">

              <div className="stat-icon">
                <CheckCircle size={22} />
              </div>

              <div>

                <span>
                  Low Risk
                </span>

                <strong>
                  {statsLoading
                    ? "..."
                    : stats.low_risk}
                </strong>

              </div>

            </div>


            <div className="stat-card">

              <div className="stat-icon">
                <AlertTriangle size={22} />
              </div>

              <div>

                <span>
                  Medium Risk
                </span>

                <strong>
                  {statsLoading
                    ? "..."
                    : stats.medium_risk}
                </strong>

              </div>

            </div>


            <div className="stat-card">

              <div className="stat-icon">
                <ShieldAlert size={22} />
              </div>

              <div>

                <span>
                  High Risk
                </span>

                <strong>
                  {statsLoading
                    ? "..."
                    : stats.high_risk}
                </strong>

              </div>

            </div>


            <div className="stat-card">

              <div className="stat-icon">
                <XCircle size={22} />
              </div>

              <div>

                <span>
                  Critical Risk
                </span>

                <strong>
                  {statsLoading
                    ? "..."
                    : stats.critical_risk}
                </strong>

              </div>

            </div>


            <div className="stat-card">

              <div className="stat-icon">
                <BarChart3 size={22} />
              </div>

              <div>

                <span>
                  Average Risk
                </span>

                <strong>
                  {statsLoading
                    ? "..."
                    : stats.average_risk_score}
                </strong>

              </div>

            </div>

          </div>


          {statsError && (
            <p className="error-text">
              {statsError}
            </p>
          )}

        </section>


        {/* SCANNER */}

        <section className="scanner-card">

          <div className="scanner-header">

            <div>

              <h3>
                URL Scanner
              </h3>

              <p>
                Enter a URL below to analyze its security risk.
              </p>

            </div>

            <Search size={24} />

          </div>


          <form
            onSubmit={scanUrl}
            className="scanner-form"
          >

            <div className="input-wrapper">

              <Search size={20} />

              <input
                type="text"
                placeholder="https://example.com"
                value={url}
                onChange={(event) =>
                  setUrl(event.target.value)
                }
              />

            </div>


            <button
              type="submit"
              disabled={loading}
            >

              {loading ? (
                <>
                  <Loader2
                    size={18}
                    className="spin"
                  />

                  Analyzing...
                </>
              ) : (
                <>
                  <Search size={18} />

                  Scan URL
                </>
              )}

            </button>

          </form>


          {error && (
            <div className="error-message">

              <AlertTriangle size={18} />

              {error}

            </div>
          )}

        </section>


        {/* RESULT */}

        {result && (

          <section
            className={`result-card ${riskClass}`}
          >

            <div className="result-header">

              <div className="result-icon">

                {getRiskIcon(
                  result.risk_level
                )}

              </div>

              <div>

                <span>
                  Analysis Result
                </span>

                <h3>
                  {result.risk_level}
                </h3>

              </div>

            </div>


            {/* RISK SCORE */}

            <div className="risk-score-box">

              <div>

                <span>
                  Risk Score
                </span>

                <strong>
                  {riskScore}
                  <small>/100</small>
                </strong>

              </div>

              <div className="risk-score-description">

                Higher scores indicate greater
                phishing risk.

              </div>

            </div>


            {/* RISK METER */}

            <div className="risk-meter-section">

              <div className="risk-meter-header">

                <span>
                  Risk Level
                </span>

                <strong>
                  {riskMeterLabel}
                </strong>

              </div>


              <div className="risk-meter">

                <div className="risk-meter-scale">

                  <span>0</span>
                  <span>30</span>
                  <span>60</span>
                  <span>80</span>
                  <span>100</span>

                </div>


                <div className="risk-meter-track">

                  <div
                    className="risk-meter-fill"
                    style={{
                      width: `${riskScore}%`
                    }}
                  />

                </div>

              </div>


              <div className="risk-meter-labels">

                <span>Low</span>
                <span>Medium</span>
                <span>High</span>
                <span>Critical</span>

              </div>

            </div>


            {/* PROBABILITIES */}

            <div className="probability-grid">

              <div className="probability-card">

                <span>
                  Phishing Probability
                </span>

                <strong>
                  {(
                    Number(
                      result.phishing_probability || 0
                    ) * 100
                  ).toFixed(2)}
                  %
                </strong>

              </div>


              <div className="probability-card">

                <span>
                  Legitimate Probability
                </span>

                <strong>
                  {(
                    Number(
                      result.legitimate_probability || 0
                    ) * 100
                  ).toFixed(2)}
                  %
                </strong>

              </div>

            </div>


            {/* SCANNED URL */}

            <div className="scanned-url">

              <span>
                Scanned URL
              </span>

              <code>
                {result.url}
              </code>

            </div>


            {/* SECURITY INDICATORS */}

            {result.security_indicators &&
              result.security_indicators.length > 0 && (

                <div className="security-indicators">

                  <div className="result-section-heading">

                    <div>

                      <h4>
                        Security Indicators
                      </h4>

                      <p>
                        Features considered during the
                        security analysis.
                      </p>

                    </div>

                    <Shield size={20} />

                  </div>


                  <div className="indicators-grid">

                    {result.security_indicators.map(
                      (indicator, index) => {

                        return (
                          <div
                            key={index}
                            className={`indicator-card ${indicator.status}`}
                          >

                            <div className="indicator-icon">

                              {indicator.status === "safe" ? (
                                <CheckCircle size={18} />
                              ) : (
                                <AlertTriangle size={18} />
                              )}

                            </div>


                            <div className="indicator-content">

                              <span>
                                {indicator.name}
                              </span>

                              <strong>
                                {indicator.value}
                              </strong>

                            </div>

                          </div>
                        );

                      }
                    )}

                  </div>

                </div>

              )}


            {/* REASONS */}

            <div className="reasons-section">

              <div className="result-section-heading">

                <div>

                  <h4>
                    Why this score?
                  </h4>

                  <p>
                    Security indicators detected during analysis.
                  </p>

                </div>

                <ShieldAlert size={20} />

              </div>


              <div className="reasons-list">

                {(result.reasons || []).map(
                  (reason, index) => {

                    return (
                      <div
                        key={index}
                        className="reason-item"
                      >

                        {result.risk_level === "LOW RISK" ? (
                          <CheckCircle size={18} />
                        ) : (
                          <AlertTriangle size={18} />
                        )}

                        <span>
                          {reason}
                        </span>

                      </div>
                    );

                  }
                )}

              </div>

            </div>

          </section>

        )}


        {/* HISTORY */}

        <section className="history-section">

          <div className="section-heading">

            <div>

              <h3>
                Scan History
              </h3>

              <p>
                Recently analyzed URLs
              </p>

            </div>

            <div className="history-actions">

              <History size={22} />

              {history.length > 0 && (

                <button
                  type="button"
                  className="clear-button"
                  onClick={clearHistory}
                >

                  <Trash2 size={16} />

                  Clear

                </button>

              )}

            </div>

          </div>


          {historyError && (
            <p className="error-text">
              {historyError}
            </p>
          )}


          {historyLoading ? (

            <div className="empty-history">

              <Loader2
                size={24}
                className="spin"
              />

              <p>
                Loading history...
              </p>

            </div>

          ) : history.length === 0 ? (

            <div className="empty-history">

              <History size={30} />

              <p>
                No scans yet.
              </p>

              <span>
                Your scanned URLs will appear here.
              </span>

            </div>

          ) : (

            <div className="history-list">

              {history.map((item) => (

                <div
                  key={item.id}
                  className="history-item"
                >

                  <div className="history-url">

                    <strong>
                      {item.url}
                    </strong>

                    <span>
                      {item.scanned_at}
                    </span>

                  </div>


                  <div
                    className={`history-risk ${getRiskClass(
                      item.risk_level
                    )}`}
                  >

                    <strong>
                      {item.risk_score}
                    </strong>

                    <span>
                      {item.risk_level}
                    </span>

                  </div>

                </div>

              ))}

            </div>

          )}

        </section>

      </main>


      {/* FOOTER */}

      <footer className="footer">

        <div className="container">

          <p>
            PhishGuard — AI-Powered URL Security Analyzer
          </p>

          <span>
            Machine Learning • Feature Engineering •
            Explainable Security Analysis
          </span>

        </div>

      </footer>

    </div>
  );
}


export default App;