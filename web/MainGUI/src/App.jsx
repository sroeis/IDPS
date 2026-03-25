import React, { useEffect, useMemo, useState } from 'react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import './App.css';

const API_BASE = 'http://localhost:3001/api';
const SERIES_MINUTES = 60;
const DROPPED_LIMIT = 12;
const TAB_ITEMS = [
  { id: 'overview', label: 'Overview' },
  { id: 'controls', label: 'Controls' },
  { id: 'signatures', label: 'Signatures' },
  { id: 'activity', label: 'Findings & Logs' },
];

const emptySignatureForm = {
  name: '',
  protocol: '',
  is_enabled: true,
  use_dynamic_threshold: false,
  action: 'ALERT',
  threshold_count: 1,
  threshold_window_seconds: 60,
  min_confidence: 70,
  cooldown_seconds: 300,
};

const emptyBaselineForm = {
  interface_name: '',
  local_ip: '',
  prefix_length: 0,
  local_mac: '',
  gateway_ip: '',
  gateway_mac: '',
  trusted_dns_servers: '',
  trusted_dhcp_server: '',
};

const emptyWifiForm = {
  interface_name: '',
  ssid: '',
  bssid: '',
  security_mode: '',
  channel_history: '',
  rssi_history_summary: '',
  is_approved: true,
};

function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [rows, setRows] = useState([]);
  const [signatures, setSignatures] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [logs, setLogs] = useState([]);
  const [findings, setFindings] = useState([]);
  const [networkBaselines, setNetworkBaselines] = useState([]);
  const [wifiProfiles, setWifiProfiles] = useState([]);
  const [droppedRows, setDroppedRows] = useState([]);
  const [droppedSeries, setDroppedSeries] = useState([]);
  const [packetSeries, setPacketSeries] = useState([]);

  const [signatureForm, setSignatureForm] = useState(emptySignatureForm);
  const [editingSignatureId, setEditingSignatureId] = useState(null);
  const [baselineForm, setBaselineForm] = useState(emptyBaselineForm);
  const [editingBaselineKey, setEditingBaselineKey] = useState('');
  const [wifiForm, setWifiForm] = useState(emptyWifiForm);
  const [editingWifiKey, setEditingWifiKey] = useState('');

  const [savedEmail, setSavedEmail] = useState('');
  const [emailDraft, setEmailDraft] = useState('');
  const [emailDirty, setEmailDirty] = useState(false);
  const [savingEmail, setSavingEmail] = useState(false);

  const [type, setType] = useState('ip');
  const [value, setValue] = useState('');
  const [droppedOffset, setDroppedOffset] = useState(0);

  const trafficSpikeSignature = useMemo(
    () => signatures.find((sig) => sig.name === 'Traffic Spike Rate'),
    [signatures]
  );
  const isTrafficSpikeForm = signatureForm.name === 'Traffic Spike Rate';
  const approvedWifiProfiles = useMemo(
    () => wifiProfiles.filter((profile) => profile.is_approved),
    [wifiProfiles]
  );

  const summaryCards = useMemo(() => {
    const recentDropCount = droppedRows.reduce((sum, row) => sum + Number(row.drop_count || 0), 0);
    const latestPacketCount = packetSeries.length ? packetSeries[packetSeries.length - 1].count : 0;
    return [
      { label: 'Active blocks', value: rows.length, hint: 'Runtime blacklist entries currently enforced' },
      { label: 'Detector findings', value: findings.length, hint: 'Most recent persisted confidence-scored findings' },
      { label: 'Latest packets/min', value: latestPacketCount, hint: 'Most recent packet bucket from the capture loop' },
      { label: 'Approved Wi-Fi profiles', value: approvedWifiProfiles.length, hint: 'Trusted SSID/BSSID combinations stored in baseline data' },
      { label: 'Recent dropped', value: recentDropCount, hint: 'Visible dropped-packet bucket total on this screen' },
      { label: 'Recent alerts', value: alerts.length, hint: 'Latest persisted alert records' },
    ];
  }, [alerts.length, approvedWifiProfiles.length, droppedRows, findings.length, packetSeries, rows.length]);

  const fetchJson = async (pathValue) => {
    const response = await fetch(`${API_BASE}${pathValue}`);
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return response.json();
  };

  const loadDashboard = async (showLoader = false) => {
    if (showLoader) {
      setLoading(true);
      setError('');
    }

    try {
      const [
        blacklistData,
        signaturesData,
        emailData,
        droppedRowsData,
        droppedSeriesData,
        packetSeriesData,
        alertsData,
        logsData,
        findingsData,
        baselineData,
        wifiData,
      ] = await Promise.all([
        fetchJson('/blacklist'),
        fetchJson('/signatures'),
        fetchJson('/profile/email').catch(() => ({ email: '' })),
        fetchJson(`/dropped-packets?limit=${DROPPED_LIMIT}&offset=0`),
        fetchJson(`/dropped-packets/series?minutes=${SERIES_MINUTES}`),
        fetchJson(`/packet-stats/series?minutes=${SERIES_MINUTES}`),
        fetchJson('/alerts?limit=10'),
        fetchJson('/logs?limit=12'),
        fetchJson('/detector-findings?limit=12'),
        fetchJson('/network/baselines'),
        fetchJson('/wifi/profiles'),
      ]);

      setRows(blacklistData);
      setSignatures(signaturesData);
      setSavedEmail(emailData.email || '');
      if (!emailDirty) {
        setEmailDraft(emailData.email || '');
      }
      setDroppedRows(droppedRowsData);
      setDroppedSeries(droppedSeriesData);
      setPacketSeries(packetSeriesData);
      setAlerts(alertsData);
      setLogs(logsData);
      setFindings(findingsData);
      setNetworkBaselines(baselineData);
      setWifiProfiles(wifiData);
      setDroppedOffset(0);
    } catch (err) {
      setError(err.message || 'Failed to load dashboard');
    } finally {
      if (showLoader) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    loadDashboard(true);
    const intervalId = setInterval(() => loadDashboard(false), 5000);
    return () => clearInterval(intervalId);
  }, [emailDirty]);

  const resetSignatureForm = () => {
    setSignatureForm(emptySignatureForm);
    setEditingSignatureId(null);
  };

  const resetBaselineForm = () => {
    setBaselineForm(emptyBaselineForm);
    setEditingBaselineKey('');
  };

  const resetWifiForm = () => {
    setWifiForm(emptyWifiForm);
    setEditingWifiKey('');
  };

  const loadMoreDropped = async () => {
    const nextOffset = droppedOffset + DROPPED_LIMIT;
    try {
      const moreRows = await fetchJson(`/dropped-packets?limit=${DROPPED_LIMIT}&offset=${nextOffset}`);
      setDroppedRows((prev) => [...prev, ...moreRows]);
      setDroppedOffset(nextOffset);
    } catch (err) {
      setError(err.message || 'Failed to load more dropped packets');
    }
  };

  const validateInput = () => {
    if (!type || !value) {
      window.alert('Please choose a type and enter a value');
      return false;
    }

    switch (type) {
      case 'ip':
        if (!/^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(value)) {
          window.alert('Invalid IP address format');
          return false;
        }
        break;
      case 'mac':
        if (!/^([0-9A-Fa-f]{2}:){5}([0-9A-Fa-f]{2})$/.test(value)) {
          window.alert('Invalid MAC address format');
          return false;
        }
        break;
      case 'port': {
        const portNum = Number(value);
        if (!/^\d+$/.test(value) || portNum < 1 || portNum > 65535) {
          window.alert('Port must be a number between 1 and 65535');
          return false;
        }
        break;
      }
      default:
        break;
    }

    return true;
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!validateInput()) return;

    const response = await fetch(`${API_BASE}/add-to-blacklist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, value }),
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      window.alert(`Failed to insert ${data.error || 'entry'}`);
      return;
    }

    setValue('');
    loadDashboard(false);
  };

  const handleDelete = async () => {
    if (!validateInput()) return;

    const response = await fetch(`${API_BASE}/delete-from-blacklist`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, value }),
    });

    if (response.status === 404) {
      window.alert('Entry not found');
      return;
    }

    if (!response.ok) {
      window.alert('Failed to delete entry');
      return;
    }

    setValue('');
    loadDashboard(false);
  };

  const deleteAll = async () => {
    const response = await fetch(`${API_BASE}/delete-all-blacklist`, { method: 'DELETE' });
    if (!response.ok) {
      window.alert('Failed to delete blacklist entries');
      return;
    }
    loadDashboard(false);
  };

  const submitSignature = async (event) => {
    event.preventDefault();
    const method = editingSignatureId ? 'PUT' : 'POST';
    const payload = {
      ...signatureForm,
      id: editingSignatureId,
      threshold_count: Number(signatureForm.threshold_count),
      threshold_window_seconds: Number(signatureForm.threshold_window_seconds),
      min_confidence: Number(signatureForm.min_confidence),
      cooldown_seconds: Number(signatureForm.cooldown_seconds),
      use_dynamic_threshold: Boolean(signatureForm.use_dynamic_threshold),
    };

    const response = await fetch(`${API_BASE}/signatures`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      window.alert(`${editingSignatureId ? 'Failed to update' : 'Failed to insert'} signature: ${data.error || 'unknown error'}`);
      return;
    }

    resetSignatureForm();
    loadDashboard(false);
  };

  const startSignatureEdit = (signature) => {
    setEditingSignatureId(signature.id);
    setSignatureForm({
      name: signature.name,
      protocol: signature.protocol || '',
      is_enabled: signature.is_enabled,
      use_dynamic_threshold: Boolean(signature.use_dynamic_threshold),
      action: signature.action,
      threshold_count: signature.threshold_count,
      threshold_window_seconds: signature.threshold_window_seconds,
      min_confidence: signature.min_confidence ?? 70,
      cooldown_seconds: signature.cooldown_seconds ?? 300,
    });
  };

  const deleteSignature = async (id) => {
    const response = await fetch(`${API_BASE}/signatures`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      window.alert(data.error || 'Failed to delete signature');
      return;
    }

    if (editingSignatureId === id) {
      resetSignatureForm();
    }
    loadDashboard(false);
  };

  const saveEmail = async () => {
    const trimmed = String(emailDraft).trim();
    if (!trimmed) {
      window.alert('Email cannot be empty');
      return;
    }

    setSavingEmail(true);
    try {
      const response = await fetch(`${API_BASE}/profile/email`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: trimmed }),
      });

      if (!response.ok) {
        window.alert('Failed to save email');
        return;
      }

      setSavedEmail(trimmed);
      setEmailDraft(trimmed);
      setEmailDirty(false);
      loadDashboard(false);
    } finally {
      setSavingEmail(false);
    }
  };

  const removeEmail = async () => {
    setSavingEmail(true);
    try {
      const response = await fetch(`${API_BASE}/profile/email`, { method: 'DELETE' });
      if (!response.ok) {
        window.alert('Failed to remove email');
        return;
      }

      setSavedEmail('');
      setEmailDraft('');
      setEmailDirty(false);
      loadDashboard(false);
    } finally {
      setSavingEmail(false);
    }
  };

  const saveBaseline = async (event) => {
    event.preventDefault();
    if (!baselineForm.interface_name.trim()) {
      window.alert('Interface name is required');
      return;
    }

    const payload = {
      ...baselineForm,
      prefix_length: Number(baselineForm.prefix_length) || 0,
      trusted_dns_servers: baselineForm.trusted_dns_servers
        .split(',')
        .map((entry) => entry.trim())
        .filter(Boolean),
    };

    const response = await fetch(`${API_BASE}/network/baselines`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      window.alert(`Failed to save baseline: ${data.error || 'unknown error'}`);
      return;
    }

    resetBaselineForm();
    loadDashboard(false);
  };

  const startBaselineEdit = (baseline) => {
    setEditingBaselineKey(baseline.interface_name);
    setBaselineForm({
      interface_name: baseline.interface_name || '',
      local_ip: baseline.local_ip || '',
      prefix_length: baseline.prefix_length || 0,
      local_mac: baseline.local_mac || '',
      gateway_ip: baseline.gateway_ip || '',
      gateway_mac: baseline.gateway_mac || '',
      trusted_dns_servers: Array.isArray(baseline.trusted_dns_servers)
        ? baseline.trusted_dns_servers.join(', ')
        : '',
      trusted_dhcp_server: baseline.trusted_dhcp_server || '',
    });
  };

  const saveWifiProfile = async (event) => {
    event.preventDefault();
    if (!wifiForm.interface_name.trim() || !wifiForm.ssid.trim() || !wifiForm.bssid.trim()) {
      window.alert('Interface name, SSID, and BSSID are required');
      return;
    }

    const response = await fetch(`${API_BASE}/wifi/profiles`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(wifiForm),
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      window.alert(`Failed to save Wi-Fi profile: ${data.error || 'unknown error'}`);
      return;
    }

    resetWifiForm();
    loadDashboard(false);
  };

  const startWifiEdit = (profile) => {
    setEditingWifiKey(`${profile.interface_name}|${profile.ssid}|${profile.bssid}`);
    setWifiForm({
      interface_name: profile.interface_name || '',
      ssid: profile.ssid || '',
      bssid: profile.bssid || '',
      security_mode: profile.security_mode || '',
      channel_history: profile.channel_history || '',
      rssi_history_summary: profile.rssi_history_summary || '',
      is_approved: Boolean(profile.is_approved),
    });
  };

  const formatChartTime = (iso) => {
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) return iso;
    return parsed.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  const formatDateTime = (valueToFormat) => {
    const parsed = new Date(valueToFormat);
    if (Number.isNaN(parsed.getTime())) return String(valueToFormat || '-');
    return parsed.toLocaleString();
  };

  const formatIdentity = (srcIp, srcMac) => {
    const parts = [srcIp, srcMac].filter(Boolean);
    return parts.length ? parts.join(' / ') : 'Unknown';
  };

  const summarizeEvidence = (evidence) => {
    if (!evidence) return '-';
    try {
      const parsed = JSON.parse(evidence);
      return Object.entries(parsed)
        .slice(0, 4)
        .map(([key, val]) => `${key}=${Array.isArray(val) ? val.join('|') : String(val)}`)
        .join(' · ');
    } catch (_err) {
      return String(evidence);
    }
  };

  if (loading) {
    return <div className="app-shell loading-state">Loading dashboard...</div>;
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">IDPS Command Center</p>
          <h1>System dashboard</h1>
        </div>
        <div className="topbar-meta topbar-meta-wide">
          <div>
            <span className="meta-label">Spike threshold</span>
            <strong>
              {trafficSpikeSignature
                ? trafficSpikeSignature.use_dynamic_threshold
                  ? 'Dynamic (3x EWMA)'
                  : `${trafficSpikeSignature.threshold_count}/${trafficSpikeSignature.threshold_window_seconds}s`
                : 'Not configured'}
            </strong>
            <p className="meta-note">
              {trafficSpikeSignature
                ? `Min confidence ${trafficSpikeSignature.min_confidence} with ${trafficSpikeSignature.cooldown_seconds}s cooldown.`
                : 'Traffic spike signature is not configured.'}
            </p>
          </div>
          <div>
            <span className="meta-label">Alert email</span>
            <strong>{savedEmail || 'Not set'}</strong>
          </div>
          <div>
            <span className="meta-label">Baselines</span>
            <strong>{networkBaselines.length} network / {wifiProfiles.length} Wi-Fi</strong>
            <p className="meta-note">Trusted gateway, DNS, DHCP, SSID, and BSSID records.</p>
          </div>
        </div>
      </header>

      {error ? <div className="error-banner">{error}</div> : null}

      <div className="tab-row">
        {TAB_ITEMS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={tab.id === activeTab ? 'tab-button active' : 'tab-button'}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'overview' ? (
        <section className="dashboard-grid">
          <div className="summary-grid panel panel-wide">
            {summaryCards.map((card) => (
              <article className="summary-card" key={card.label}>
                <span>{card.label}</span>
                <strong>{card.value}</strong>
                <p>{card.hint}</p>
              </article>
            ))}
          </div>

          <section className="panel chart-panel">
            <div className="panel-header">
              <div>
                <h2>Dropped packets</h2>
                <p>Bucketed per minute over the last {SERIES_MINUTES} minutes.</p>
              </div>
            </div>
            <div className="chart-wrap">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={droppedSeries}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="t" tickFormatter={formatChartTime} minTickGap={24} />
                  <YAxis allowDecimals={false} />
                  <Tooltip labelFormatter={formatChartTime} formatter={(count) => [count, 'drops']} />
                  <Line type="monotone" dataKey="count" stroke="#d04d36" strokeWidth={2.5} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </section>

          <section className="panel chart-panel">
            <div className="panel-header">
              <div>
                <h2>Overall packets</h2>
                <p>All observed packets aggregated into 1-minute buckets.</p>
              </div>
            </div>
            <div className="chart-wrap">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={packetSeries}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="t" tickFormatter={formatChartTime} minTickGap={24} />
                  <YAxis allowDecimals={false} />
                  <Tooltip labelFormatter={formatChartTime} formatter={(count) => [count, 'packets']} />
                  <Line type="monotone" dataKey="count" stroke="#1e6f5c" strokeWidth={2.5} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </section>

          <section className="panel table-panel">
            <div className="panel-header">
              <div>
                <h2>Recent detector findings</h2>
                <p>Confidence-scored detections with parsed evidence snapshots.</p>
              </div>
            </div>
            <div className="table-wrap compact">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Attack</th>
                    <th>Confidence</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((finding) => (
                    <tr key={finding.id}>
                      <td>{formatDateTime(finding.created_at)}</td>
                      <td>
                        <strong>{finding.signature_name || `Attack ${finding.attack_id}`}</strong>
                        <span className="row-subtitle">{finding.message}</span>
                      </td>
                      <td>{finding.confidence}</td>
                      <td>{formatIdentity(finding.src_ip, finding.src_mac)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel table-panel">
            <div className="panel-header">
              <div>
                <h2>Recent alerts</h2>
                <p>Persisted alert events generated after confidence and cooldown checks.</p>
              </div>
            </div>
            <div className="table-wrap compact">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Type</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((alert) => (
                    <tr key={alert.id}>
                      <td>{formatDateTime(alert.created_at)}</td>
                      <td>{alert.signature_name || alert.alert_type}</td>
                      <td>{formatIdentity(alert.src_ip, alert.src_mac)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </section>
      ) : null}

      {activeTab === 'controls' ? (
        <section className="content-grid controls-grid">
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>Blacklist control</h2>
                <p>Add, remove, or clear blocked IPs, MACs, and ports.</p>
              </div>
            </div>
            <form className="stack-form" onSubmit={handleSubmit}>
              <div className="segmented-control">
                {['ip', 'mac', 'port'].map((entryType) => (
                  <label key={entryType} className={entryType === type ? 'segment active' : 'segment'}>
                    <input
                      type="radio"
                      name="entryType"
                      value={entryType}
                      checked={type === entryType}
                      onChange={(event) => setType(event.target.value)}
                    />
                    <span>{entryType.toUpperCase()}</span>
                  </label>
                ))}
              </div>
              <label>
                Value
                <input value={value} onChange={(event) => setValue(event.target.value)} placeholder="Enter IP, MAC, or port" />
              </label>
              <div className="button-row">
                <button type="submit">Add to blacklist</button>
                <button type="button" className="secondary-button" onClick={handleDelete}>
                  Delete entry
                </button>
                <button type="button" className="ghost-button" onClick={deleteAll}>
                  Clear all
                </button>
              </div>
            </form>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>Alert routing</h2>
                <p>Configure the email destination for alert notifications.</p>
              </div>
            </div>
            <div className="stack-form">
              <label>
                Alert email
                <input
                  value={emailDraft}
                  onChange={(event) => {
                    setEmailDraft(event.target.value);
                    setEmailDirty(true);
                  }}
                  placeholder="name@example.com"
                />
              </label>
              <div className="button-row">
                <button type="button" onClick={saveEmail} disabled={savingEmail}>
                  {savingEmail ? 'Saving...' : 'Save email'}
                </button>
                <button type="button" className="secondary-button" onClick={removeEmail} disabled={savingEmail}>
                  Remove email
                </button>
                <button
                  type="button"
                  className="ghost-button"
                  onClick={() => {
                    setEmailDraft(savedEmail);
                    setEmailDirty(false);
                  }}
                >
                  Reset
                </button>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>Network baseline</h2>
                <p>Trusted gateway, resolver, DHCP, and local interface context.</p>
              </div>
            </div>
            <form className="stack-form" onSubmit={saveBaseline}>
              <div className="two-column-form">
                <label>
                  Interface name
                  <input
                    value={baselineForm.interface_name}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, interface_name: event.target.value }))}
                    placeholder="eth0"
                  />
                </label>
                <label>
                  Prefix length
                  <input
                    type="number"
                    min={0}
                    max={32}
                    value={baselineForm.prefix_length}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, prefix_length: event.target.value }))}
                  />
                </label>
                <label>
                  Local IP
                  <input
                    value={baselineForm.local_ip}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, local_ip: event.target.value }))}
                    placeholder="192.168.1.10"
                  />
                </label>
                <label>
                  Local MAC
                  <input
                    value={baselineForm.local_mac}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, local_mac: event.target.value }))}
                    placeholder="aa:bb:cc:dd:ee:ff"
                  />
                </label>
                <label>
                  Gateway IP
                  <input
                    value={baselineForm.gateway_ip}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, gateway_ip: event.target.value }))}
                    placeholder="192.168.1.1"
                  />
                </label>
                <label>
                  Gateway MAC
                  <input
                    value={baselineForm.gateway_mac}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, gateway_mac: event.target.value }))}
                    placeholder="aa:bb:cc:dd:ee:ff"
                  />
                </label>
                <label>
                  Trusted DNS servers
                  <input
                    value={baselineForm.trusted_dns_servers}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, trusted_dns_servers: event.target.value }))}
                    placeholder="8.8.8.8, 1.1.1.1"
                  />
                </label>
                <label>
                  Trusted DHCP server
                  <input
                    value={baselineForm.trusted_dhcp_server}
                    onChange={(event) => setBaselineForm((prev) => ({ ...prev, trusted_dhcp_server: event.target.value }))}
                    placeholder="192.168.1.1"
                  />
                </label>
              </div>
              <div className="button-row">
                <button type="submit">{editingBaselineKey ? 'Save baseline' : 'Create baseline'}</button>
                {editingBaselineKey ? (
                  <button type="button" className="ghost-button" onClick={resetBaselineForm}>
                    Cancel edit
                  </button>
                ) : null}
              </div>
            </form>
            <div className="selection-list">
              {networkBaselines.map((baseline) => (
                <button
                  key={baseline.interface_name}
                  type="button"
                  className="selection-item"
                  onClick={() => startBaselineEdit(baseline)}
                >
                  <strong>{baseline.interface_name}</strong>
                  <span>{baseline.gateway_ip || 'No gateway'} / {(baseline.trusted_dns_servers || []).join(', ') || 'No DNS baseline'}</span>
                </button>
              ))}
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>Wi-Fi profile</h2>
                <p>Store approved SSID and BSSID combinations for Evil Twin detection.</p>
              </div>
            </div>
            <form className="stack-form" onSubmit={saveWifiProfile}>
              <div className="two-column-form">
                <label>
                  Interface name
                  <input
                    value={wifiForm.interface_name}
                    onChange={(event) => setWifiForm((prev) => ({ ...prev, interface_name: event.target.value }))}
                    placeholder="wlan0"
                  />
                </label>
                <label>
                  SSID
                  <input
                    value={wifiForm.ssid}
                    onChange={(event) => setWifiForm((prev) => ({ ...prev, ssid: event.target.value }))}
                    placeholder="OfficeWiFi"
                  />
                </label>
                <label>
                  BSSID
                  <input
                    value={wifiForm.bssid}
                    onChange={(event) => setWifiForm((prev) => ({ ...prev, bssid: event.target.value }))}
                    placeholder="aa:bb:cc:dd:ee:ff"
                  />
                </label>
                <label>
                  Security mode
                  <input
                    value={wifiForm.security_mode}
                    onChange={(event) => setWifiForm((prev) => ({ ...prev, security_mode: event.target.value }))}
                    placeholder="WPA2"
                  />
                </label>
                <label>
                  Channel history
                  <input
                    value={wifiForm.channel_history}
                    onChange={(event) => setWifiForm((prev) => ({ ...prev, channel_history: event.target.value }))}
                    placeholder="1,6,11"
                  />
                </label>
                <label>
                  RSSI summary
                  <input
                    value={wifiForm.rssi_history_summary}
                    onChange={(event) => setWifiForm((prev) => ({ ...prev, rssi_history_summary: event.target.value }))}
                    placeholder="-52 avg"
                  />
                </label>
              </div>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={wifiForm.is_approved}
                  onChange={(event) => setWifiForm((prev) => ({ ...prev, is_approved: event.target.checked }))}
                />
                Approved profile
              </label>
              <div className="button-row">
                <button type="submit">{editingWifiKey ? 'Save profile' : 'Create profile'}</button>
                {editingWifiKey ? (
                  <button type="button" className="ghost-button" onClick={resetWifiForm}>
                    Cancel edit
                  </button>
                ) : null}
              </div>
            </form>
            <div className="selection-list">
              {wifiProfiles.map((profile) => (
                <button
                  key={`${profile.interface_name}|${profile.ssid}|${profile.bssid}`}
                  type="button"
                  className="selection-item"
                  onClick={() => startWifiEdit(profile)}
                >
                  <strong>{profile.ssid}</strong>
                  <span>{profile.bssid} · {profile.interface_name} · {profile.is_approved ? 'Approved' : 'Observed only'}</span>
                </button>
              ))}
            </div>
          </section>

          <section className="panel table-panel panel-span-2">
            <div className="panel-header">
              <div>
                <h2>Current blacklist</h2>
                <p>Live entries mirrored into the runtime block maps.</p>
              </div>
            </div>
            <div className="table-wrap tall">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Type</th>
                    <th>Value</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={row.id}>
                      <td>{row.id}</td>
                      <td>{row.entrytype}</td>
                      <td>{row.value}</td>
                      <td>{formatDateTime(row.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </section>
      ) : null}

      {activeTab === 'signatures' ? (
        <section className="content-grid signature-grid">
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>{editingSignatureId ? 'Edit signature' : 'Add signature'}</h2>
                <p>Configure thresholds, confidence gates, cooldowns, and actions.</p>
              </div>
            </div>
            <form className="stack-form" onSubmit={submitSignature}>
              <label>
                Name
                <input
                  value={signatureForm.name}
                  onChange={(event) => setSignatureForm((prev) => ({ ...prev, name: event.target.value }))}
                  placeholder="Signature name"
                />
              </label>
              <div className="two-column-form">
                <label>
                  Protocol
                  <select
                    value={signatureForm.protocol}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, protocol: event.target.value }))}
                  >
                    <option value="">ALL</option>
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                    <option value="ICMP">ICMP</option>
                    <option value="ARP">ARP</option>
                  </select>
                </label>
                <label>
                  Action
                  <select
                    value={signatureForm.action}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, action: event.target.value }))}
                  >
                    <option value="ALERT">ALERT</option>
                    <option value="BLOCK">BLOCK</option>
                    <option value="DROP">DROP</option>
                    <option value="LOG">LOG</option>
                  </select>
                </label>
                <label>
                  Threshold count
                  <input
                    type="number"
                    min={1}
                    value={signatureForm.threshold_count}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, threshold_count: event.target.value }))}
                  />
                </label>
                <label>
                  Window seconds
                  <input
                    type="number"
                    min={1}
                    value={signatureForm.threshold_window_seconds}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, threshold_window_seconds: event.target.value }))}
                  />
                </label>
                <label>
                  Min confidence
                  <input
                    type="number"
                    min={0}
                    max={100}
                    value={signatureForm.min_confidence}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, min_confidence: event.target.value }))}
                  />
                </label>
                <label>
                  Cooldown seconds
                  <input
                    type="number"
                    min={1}
                    value={signatureForm.cooldown_seconds}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, cooldown_seconds: event.target.value }))}
                  />
                </label>
              </div>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={signatureForm.is_enabled}
                  onChange={(event) => setSignatureForm((prev) => ({ ...prev, is_enabled: event.target.checked }))}
                />
                Enabled
              </label>
              {isTrafficSpikeForm ? (
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={signatureForm.use_dynamic_threshold}
                    onChange={(event) => setSignatureForm((prev) => ({ ...prev, use_dynamic_threshold: event.target.checked }))}
                  />
                  Dynamic threshold
                </label>
              ) : null}
              {isTrafficSpikeForm ? (
                <p>
                  {signatureForm.use_dynamic_threshold
                    ? 'Threshold count is recalculated from the runtime EWMA baseline.'
                    : 'Threshold count is used as a fixed packets-per-window trigger.'}
                </p>
              ) : null}
              <div className="button-row">
                <button type="submit">{editingSignatureId ? 'Save changes' : 'Add signature'}</button>
                {editingSignatureId ? (
                  <button type="button" className="ghost-button" onClick={resetSignatureForm}>
                    Cancel edit
                  </button>
                ) : null}
              </div>
            </form>
          </section>

          <section className="panel table-panel">
            <div className="panel-header">
              <div>
                <h2>Active signatures</h2>
                <p>Attack id 4 is now DNS Spoofing, with confidence and cooldown controls exposed.</p>
              </div>
            </div>
            <div className="table-wrap tall">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Protocol</th>
                    <th>Action</th>
                    <th>Threshold</th>
                    <th>Confidence</th>
                    <th>Cooldown</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {signatures.map((sig) => {
                    const pinned = sig.name === 'Traffic Spike Rate';
                    return (
                      <tr key={sig.id}>
                        <td>{sig.name}</td>
                        <td>{sig.protocol || 'ALL'}</td>
                        <td>{sig.action}</td>
                        <td>
                          {sig.name === 'Traffic Spike Rate' && sig.use_dynamic_threshold
                            ? `Dynamic / ${sig.threshold_window_seconds}s`
                            : `${sig.threshold_count} / ${sig.threshold_window_seconds}s`}
                        </td>
                        <td>{sig.min_confidence}</td>
                        <td>{sig.cooldown_seconds}s</td>
                        <td>{sig.is_enabled ? 'Enabled' : 'Disabled'}</td>
                        <td>
                          <div className="inline-actions">
                            <button type="button" className="secondary-button" onClick={() => startSignatureEdit(sig)}>
                              Edit
                            </button>
                            <button
                              type="button"
                              className="ghost-button"
                              disabled={pinned}
                              onClick={() => deleteSignature(sig.id)}
                            >
                              {pinned ? 'Pinned' : 'Delete'}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </section>
      ) : null}

      {activeTab === 'activity' ? (
        <section className="content-grid activity-grid">
          <section className="panel table-panel panel-span-2">
            <div className="panel-header">
              <div>
                <h2>Detector findings</h2>
                <p>Structured findings with evidence captured before action routing and cooldown suppression.</p>
              </div>
            </div>
            <div className="table-wrap tall">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Attack</th>
                    <th>Confidence</th>
                    <th>Source</th>
                    <th>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((finding) => (
                    <tr key={finding.id}>
                      <td>{formatDateTime(finding.created_at)}</td>
                      <td>
                        <strong>{finding.signature_name || `Attack ${finding.attack_id}`}</strong>
                        <span className="row-subtitle">{finding.message}</span>
                      </td>
                      <td>{finding.confidence}</td>
                      <td>{formatIdentity(finding.src_ip, finding.src_mac)}</td>
                      <td className="table-note">{summarizeEvidence(finding.evidence_json)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel table-panel">
            <div className="panel-header">
              <div>
                <h2>Alerts table</h2>
                <p>Alerts emitted after signatures pass confidence and cooldown checks.</p>
              </div>
            </div>
            <div className="table-wrap tall">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Alert</th>
                    <th>Source</th>
                    <th>Count</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((alert) => (
                    <tr key={alert.id}>
                      <td>{formatDateTime(alert.created_at)}</td>
                      <td>
                        <strong>{alert.signature_name || alert.alert_type}</strong>
                        <span className="row-subtitle">{alert.message}</span>
                      </td>
                      <td>{formatIdentity(alert.src_ip, alert.src_mac)}</td>
                      <td>{alert.packet_count || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel table-panel">
            <div className="panel-header">
              <div>
                <h2>Security logs</h2>
                <p>Audit trail for alert, block, unblock, and drop-bucket actions.</p>
              </div>
            </div>
            <div className="table-wrap tall">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Action</th>
                    <th>Source</th>
                    <th>Refs</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => (
                    <tr key={log.id}>
                      <td>{formatDateTime(log.created_at)}</td>
                      <td>
                        <strong>{log.action_type}</strong>
                        <span className="row-subtitle">{log.message}</span>
                      </td>
                      <td>{formatIdentity(log.src_ip, log.src_mac)}</td>
                      <td>
                        {log.alert_id ? `Alert #${log.alert_id}` : ''}
                        {log.alert_id && log.dropped_packet_bucket_id ? ' · ' : ''}
                        {log.dropped_packet_bucket_id ? `Drop #${log.dropped_packet_bucket_id}` : ''}
                        {!log.alert_id && !log.dropped_packet_bucket_id ? '-' : ''}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </section>
      ) : null}
    </div>
  );
}

export default App;
