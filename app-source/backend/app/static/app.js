'use strict';

const state = {
  csrf: null,
  user: null,
  page: 'dashboard',
  aps: [],
  credentials: [],
  backups: [],
  backupPolicy: null,
  backupStatus: [],
  diagnostics: null,
  diagBundles: [],
  diagAp: null,
  bundle: null,
  exportHostKey: null,
  jobs: [],
  audit: [],
  wirelessProfiles: [],
  deployments: [],
  assignments: [],
  platformCatalog: null,
  deploymentPreview: null,
  deploymentPreviewSignature: null,
  currentDeployment: null,
  editingWirelessProfile: null,
  pollTimer: null,
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

function canWrite() {
  return state.user?.role === 'administrator';
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

function bytes(value) {
  if (!Number.isFinite(Number(value))) return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let amount = Number(value);
  let index = 0;
  while (amount >= 1024 && index < units.length - 1) {
    amount /= 1024;
    index += 1;
  }
  return `${amount.toFixed(index ? 1 : 0)} ${units[index]}`;
}

function shortHash(value) {
  if (!value) return '—';
  return value.length > 24 ? `${value.slice(0, 14)}…${value.slice(-8)}` : value;
}

function relativeTime(value) {
  if (!value) return 'never';
  const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  if (!Number.isFinite(seconds)) return '—';
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds} s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} days ago`;
}

function safeJson(value) {
  try {
    return JSON.stringify(value ?? {}, null, 2);
  } catch (_) {
    return '{}';
  }
}

function formatApiDetail(detail) {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map((item) => {
      const location = Array.isArray(item.loc) ? item.loc.filter((part) => part !== 'body').join('.') : '';
      return `${location ? `${location}: ` : ''}${item.msg || 'validation failed'}`;
    }).join('; ');
  }
  if (detail && typeof detail === 'object') {
    if (typeof detail.message === 'string') return detail.message;
    return safeJson(detail);
  }
  return 'Request failed';
}

function showToast(message, isError = false) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.toggle('error', isError);
  toast.classList.add('visible');
  window.setTimeout(() => toast.classList.remove('visible'), 4400);
}

async function api(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) headers.set('Content-Type', 'application/json');
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && state.csrf) headers.set('X-CSRF-Token', state.csrf);
  const response = await fetch(path, { ...options, method, headers, credentials: 'same-origin' });
  if (response.status === 401) {
    showLogin();
    throw new Error('Your session expired. Sign in again.');
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      detail = formatApiDetail(body.detail ?? detail);
    } catch (_) {
      // Keep the generic failure message when the server did not return JSON.
    }
    throw new Error(detail);
  }
  if (response.status === 204) return null;
  const contentType = response.headers.get('content-type') || '';
  return contentType.includes('application/json') ? response.json() : response;
}

function createCell(text, className = '') {
  const td = document.createElement('td');
  td.textContent = text ?? '—';
  if (className) td.className = className;
  return td;
}

function statusBadge(statusValue) {
  const span = document.createElement('span');
  const status = String(statusValue || 'unknown');
  span.className = `status ${status.replace(/[^a-z0-9_-]/gi, '_').toLowerCase()}`;
  span.textContent = status.replaceAll('_', ' ');
  return span;
}

function actionButton(label, action, id, className = 'secondary') {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = label;
  button.className = className;
  button.dataset.action = action;
  button.dataset.id = id;
  return button;
}

function detailTile(label, value) {
  const tile = document.createElement('div');
  tile.className = 'detail-tile';
  const small = document.createElement('small');
  small.textContent = label;
  const strong = document.createElement('strong');
  strong.textContent = value ?? '—';
  tile.append(small, strong);
  return tile;
}

function mapById(values) {
  return new Map(values.map((value) => [value.id, value]));
}

function showLogin() {
  state.user = null;
  state.csrf = null;
  $('#app-shell').classList.add('hidden');
  $('#login-view').classList.remove('hidden');
  if (state.pollTimer) window.clearInterval(state.pollTimer);
}

function showApp() {
  $('#login-view').classList.add('hidden');
  $('#app-shell').classList.remove('hidden');
  $('#current-user').textContent = `${state.user.username} · ${state.user.role}`;
  updateContextAction();
  startPolling();
}

async function restoreSession() {
  try {
    const data = await api('/api/v1/auth/me');
    state.user = data.user;
    state.csrf = data.csrf_token;
    showApp();
    if (state.user.must_change_password) {
      openPasswordDialog(true);
    } else {
      await loadPage('dashboard');
    }
  } catch (_) {
    showLogin();
  }
}

async function handleLogin(event) {
  event.preventDefault();
  $('#login-error').textContent = '';
  try {
    const data = await api('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username: $('#login-username').value,
        password: $('#login-password').value,
      }),
    });
    state.user = data.user;
    state.csrf = data.csrf_token;
    $('#login-password').value = '';
    showApp();
    if (state.user.must_change_password) openPasswordDialog(true);
    else await loadPage('dashboard');
  } catch (error) {
    $('#login-error').textContent = error.message;
  }
}

async function logout() {
  try {
    await api('/api/v1/auth/logout', { method: 'POST' });
  } catch (_) {
    // The local session is still cleared if the server session has already expired.
  }
  showLogin();
}

function pageMetadata(page) {
  return {
    dashboard: ['Operations overview', 'Dashboard'],
    aps: ['Inventory and trust', 'Access Points'],
    sites: ['Sites, floor plans and coverage', 'Sites & Maps'],
    security: ['Authentication and access control', 'Security'],
    help: ['Guides, CLI reference and troubleshooting', 'Help & CLI guide'],
    radius: ['Hosted authentication server', 'RADIUS'],
    netsvc: ['Management and logging', 'Network Services'],
    clusters: ['Conductors and members', 'Clusters'],
    firmware: ['Images and upgrades', 'Firmware'],
    guests: ['Clients and guest access', 'Guests & Clients'],
    platforms: ['Compatibility policy', 'Platform Catalog'],
    wireless: ['Structured desired state', 'Wireless Profiles'],
    deployments: ['Canary-first change control', 'Deployments'],
    compliance: ['Verified configuration state', 'Compliance'],
    credentials: ['Encrypted vault', 'Credential Profiles'],
    backups: ['Configuration history', 'Backups'],
    diagnostics: ['Health and support data', 'Diagnostics'],
    jobs: ['Automation engine', 'Jobs'],
    audit: ['Accountability', 'Audit Log'],
  }[page] || ['Operations', page];
}

function updateContextAction() {
  const button = $('#context-action-button');
  if (!canWrite()) {
    button.classList.add('hidden');
    return;
  }
  const actions = {
    dashboard: ['Add AP', 'add-ap'],
    aps: ['Add AP', 'add-ap'],
    wireless: ['Create profile', 'add-wireless'],
    deployments: ['Plan deployment', 'add-deployment'],
  };
  const value = actions[state.page];
  button.classList.toggle('hidden', !value);
  if (value) {
    button.textContent = value[0];
    button.dataset.contextAction = value[1];
  } else {
    delete button.dataset.contextAction;
  }
}

async function loadPage(page, quiet = false) {
  // Leaving Sites & Maps with unsaved drawing edits needs a deliberate choice.
  if (state.page === 'sites' && page !== 'sites' && typeof fpConfirmLeave === 'function' && !fpConfirmLeave()) return;
  state.page = page;
  $$('#nav button').forEach((button) => button.classList.toggle('active', button.dataset.page === page));
  $$('.page').forEach((section) => section.classList.toggle('active', section.id === `page-${page}`));
  const [eyebrow, title] = pageMetadata(page);
  $('#page-eyebrow').textContent = eyebrow;
  $('#page-title').textContent = title;
  updateContextAction();
  try {
    if (page === 'dashboard') await loadDashboard();
    if (page === 'aps') await loadAps();
    if (page === 'sites') await loadSites();
    if (page === 'security' || page === 'netsvc' || page === 'guests') await loadNcPage(page);
    if (page === 'clusters') await Clusters.load();
    if (page === 'firmware') await Firmware.load();
    if (page === 'radius') await Radius.load();
    if (page === 'help') await loadHelp();
    if (page === 'platforms') await loadPlatforms();
    if (page === 'wireless') await loadWirelessProfiles();
    if (page === 'deployments') await loadDeployments();
    if (page === 'compliance') await loadCompliance();
    if (page === 'credentials') await loadCredentials();
    if (page === 'backups') await loadBackups();
    if (page === 'diagnostics') await loadDiagnostics();
    if (page === 'jobs') await loadJobs();
    if (page === 'audit') await loadAudit();
  } catch (error) {
    if (!quiet) showToast(error.message, true);
  }
}

function appendMetric(container, label, value) {
  const row = document.createElement('div');
  row.className = 'metric-row';
  const span = document.createElement('span');
  span.textContent = label;
  const strong = document.createElement('strong');
  strong.textContent = value;
  row.append(span, strong);
  container.append(row);
}

async function loadDashboard() {
  const [dashboard, aps, profiles, deployments, assignments, backupStatus] = await Promise.all([
    api('/api/v1/dashboard'),
    api('/api/v1/aps'),
    api('/api/v1/wireless-profiles'),
    api('/api/v1/deployments?limit=20'),
    api('/api/v1/managed-ssids'),
    api('/api/v1/backup-status'),
  ]);
  state.aps = aps;
  state.wirelessProfiles = profiles;
  state.deployments = deployments;
  state.assignments = assignments;

  const cards = [
    ['Access points', dashboard.access_points_total, `${dashboard.access_points_online} online`],
    ['Write eligible', dashboard.access_points_write_eligible, 'reviewed Instant platforms'],
    ['Read only', dashboard.access_points_read_only, 'policy or rediscovery required'],
    ['Attention', dashboard.access_points_attention, 'trust or reachability'],
    ['Clients', dashboard.client_count, 'last collected state'],
    ['WLANs', dashboard.wlan_count, 'reported by APs'],
    ['Profiles', dashboard.wireless_profiles_total, 'desired-state objects'],
    ['Active changes', dashboard.deployments_active, 'queued or running'],
    ['Drifted', dashboard.assignments_drifted, 'managed assignments'],
    ['Backups', dashboard.backups_total, 'encrypted snapshots'],
    ['Last good backup', relativeTime(dashboard.backup_health?.last_success_at), 'any access point'],
    [
      'Backup problems',
      (dashboard.backup_health?.access_points_failing ?? 0) + (dashboard.backup_health?.access_points_overdue ?? 0),
      `${dashboard.backup_health?.changed_outside_manager_7d ?? 0} changed outside the manager (7 d)`,
    ],
  ];
  const grid = $('#summary-grid');
  grid.replaceChildren();
  cards.forEach(([label, value, note]) => {
    const card = document.createElement('article');
    card.className = 'summary-card';
    const span = document.createElement('span');
    span.textContent = label;
    const strong = document.createElement('strong');
    strong.textContent = value;
    const small = document.createElement('small');
    small.textContent = note;
    card.append(span, strong, small);
    grid.append(card);
  });

  const apBody = $('#dashboard-ap-body');
  apBody.replaceChildren();
  aps.slice(0, 8).forEach((ap) => {
    const row = document.createElement('tr');
    row.append(
      createCell(ap.name || 'Unnamed'),
      createCell(ap.address, 'mono'),
      createCell(ap.model),
      createCell(ap.firmware_version),
    );
    const statusCell = document.createElement('td');
    statusCell.append(statusBadge(ap.status));
    row.append(statusCell, createCell(String(ap.device_data?.client_count ?? 0)), createCell(formatDate(ap.last_backup_at)));
    apBody.append(row);
  });

  const identity = $('#identity-summary');
  identity.replaceChildren();
  appendMetric(identity, 'Awaiting approval', aps.filter((ap) => ap.status === 'awaiting_trust').length);
  appendMetric(identity, 'Identity mismatch', aps.filter((ap) => ap.status === 'identity_mismatch').length);
  appendMetric(identity, 'REST trusted', aps.filter((ap) => ap.tls_trusted_at).length);
  appendMetric(identity, 'SSH trusted', aps.filter((ap) => ap.ssh_trusted_at).length);

  const profileNames = new Map(profiles.map((profile) => [profile.id, profile.name]));
  const deploymentBody = $('#dashboard-deployment-body');
  deploymentBody.replaceChildren();
  deployments.slice(0, 6).forEach((deployment) => {
    const row = document.createElement('tr');
    row.append(
      createCell(formatDate(deployment.created_at)),
      createCell(profileNames.get(deployment.wireless_profile_id) || deployment.plan?.profile?.name || 'Unknown'),
      createCell(deployment.operation),
      createCell(String(deployment.plan?.target_ids?.length ?? 0)),
    );
    const statusCell = document.createElement('td');
    statusCell.append(statusBadge(deployment.status));
    row.append(statusCell, createCell(formatDate(deployment.finished_at)));
    deploymentBody.append(row);
  });

  const compliance = $('#compliance-summary');
  compliance.replaceChildren();
  appendMetric(compliance, 'Compliant', assignments.filter((item) => item.status === 'compliant').length);
  appendMetric(compliance, 'Drifted', assignments.filter((item) => item.status === 'drifted').length);
  appendMetric(compliance, 'Unknown', assignments.filter((item) => item.status === 'unknown').length);
  appendMetric(compliance, 'Managed total', assignments.length);

  renderDashboardBackupHealth(dashboard.backup_health, backupStatus);
}

async function loadAps() {
  state.aps = await api('/api/v1/aps');
  const body = $('#ap-table-body');
  body.replaceChildren();
  $('#ap-empty').classList.toggle('hidden', state.aps.length > 0);
  state.aps.forEach((ap) => {
    const row = document.createElement('tr');
    row.append(
      createCell(ap.name || 'Unnamed'),
      createCell(ap.address, 'mono'),
      createCell(ap.model),
      createCell(ap.serial_number, 'mono'),
      createCell(ap.firmware_version),
      createCell(ap.active_protocol),
    );
    const statusCell = document.createElement('td');
    statusCell.append(statusBadge(ap.status));
    const compatibilityCell = document.createElement('td');
    const compatibilityBadge = statusBadge(ap.compatibility_status || 'rediscovery_required');
    compatibilityBadge.title = ap.compatibility_reason || '';
    compatibilityCell.append(compatibilityBadge);
    row.append(statusCell, compatibilityCell, createCell(formatDate(ap.last_seen_at)));
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    actions.append(actionButton('Details', 'details', ap.id));
    if (canWrite()) {
      if (['awaiting_trust', 'identity_mismatch'].includes(ap.status)) actions.append(actionButton('Review trust', 'trust', ap.id, 'danger-safe'));
      if (ap.status === 'online') actions.append(actionButton('Backup', 'backup', ap.id));
      if (ap.capabilities?.ssh_reachable) actions.append(actionButton('SSH', 'ssh', ap.id));
      if (ap.capabilities?.ssh_reachable && ap.ssh_trusted_at) actions.append(actionButton('Settings', 'settings', ap.id));
      actions.append(actionButton('Reprobe', 'reprobe', ap.id));
      actions.append(actionButton('Delete', 'delete-ap', ap.id, 'danger-button'));
    }
    row.append(actions);
    body.append(row);
  });
}

function renderPlatformCatalog() {
  const catalog = state.platformCatalog;
  if (!catalog) return;
  const query = ($('#platform-filter')?.value || '').trim().toLowerCase();
  const models = catalog.models.filter((item) => {
    const haystack = [item.model, item.series, item.family, item.wifi_generation, item.form_factor, ...(item.wlan_bands || []), ...(item.management_modes || [])].join(' ').toLowerCase();
    return !query || haystack.includes(query);
  });

  const summary = $('#platform-summary');
  summary.replaceChildren();
  [
    ['Cataloged models', catalog.model_count, `policy ${catalog.catalog_version}`],
    ['Instant-capable', catalog.models.filter((item) => item.management_modes.includes('instant8')).length, `through ${catalog.effective_instant_release}`],
    ['AOS 10 detected', catalog.models.filter((item) => item.management_modes.includes('aos10')).length, 'writes only where validated on hardware'],
    ['6 GHz capable', catalog.models.filter((item) => item.wlan_bands.includes('6')).length, 'hardware capability; runtime is authoritative'],
  ].forEach(([label, value, note]) => {
    const card = document.createElement('article');
    card.className = 'summary-card';
    const span = document.createElement('span');
    span.textContent = label;
    const strong = document.createElement('strong');
    strong.textContent = value;
    const small = document.createElement('small');
    small.textContent = note;
    card.append(span, strong, small);
    summary.append(card);
  });

  const body = $('#platform-table-body');
  body.replaceChildren();
  models.forEach((item) => {
    const row = document.createElement('tr');
    row.append(
      createCell(item.model, 'mono'),
      createCell(item.series),
      createCell(item.wifi_generation),
      createCell(item.wlan_bands.join(' / ') || '—'),
      createCell(item.instant_min && item.instant_max ? `${item.instant_min} – ${item.instant_max}` : 'AOS 10 detection only'),
      createCell(item.management_modes.join(', ')),
      createCell(item.form_factor),
    );
    const common = document.createElement('td');
    common.append(statusBadge(item.common_wlan_profile ? 'supported' : 'read_only'));
    common.querySelector('span').textContent = item.common_wlan_profile ? 'validated' : 'read only';
    row.append(common);
    body.append(row);
  });
}

async function loadPlatforms() {
  state.platformCatalog = await api('/api/v1/platforms');
  renderPlatformCatalog();
}

async function loadWirelessProfiles() {
  state.wirelessProfiles = await api('/api/v1/wireless-profiles');
  const body = $('#wireless-table-body');
  body.replaceChildren();
  $('#wireless-empty').classList.toggle('hidden', state.wirelessProfiles.length > 0);
  state.wirelessProfiles.forEach((profile) => {
    const row = document.createElement('tr');
    row.append(
      createCell(profile.name),
      createCell(profile.essid),
      createCell(profile.security_mode),
      createCell(String(profile.vlan_id)),
      createCell(profile.rf_band === 'all' ? '2.4 + 5 GHz' : `${profile.rf_band} GHz`),
    );
    const enabled = document.createElement('td');
    enabled.append(statusBadge(profile.enabled ? 'online' : 'unknown'));
    enabled.querySelector('span').textContent = profile.enabled ? 'enabled' : 'disabled';
    row.append(enabled, createCell(`r${profile.revision}`), createCell(formatDate(profile.updated_at)));
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    if (canWrite()) {
      actions.append(actionButton('Edit', 'edit-wireless', profile.id));
      actions.append(actionButton('Deploy', 'deploy-wireless', profile.id, 'primary'));
      actions.append(actionButton('Delete', 'delete-wireless', profile.id, 'danger-button'));
    } else {
      actions.append(actionButton('View', 'edit-wireless', profile.id));
    }
    row.append(actions);
    body.append(row);
  });
}

async function loadDeployments() {
  const [deployments, profiles, aps] = await Promise.all([
    api('/api/v1/deployments?limit=200'),
    state.wirelessProfiles.length ? Promise.resolve(state.wirelessProfiles) : api('/api/v1/wireless-profiles'),
    state.aps.length ? Promise.resolve(state.aps) : api('/api/v1/aps'),
  ]);
  state.deployments = deployments;
  state.wirelessProfiles = profiles;
  state.aps = aps;
  const profileNames = new Map(profiles.map((profile) => [profile.id, profile.name]));
  const apNames = new Map(aps.map((ap) => [ap.id, ap.name || ap.address]));
  const body = $('#deployment-table-body');
  body.replaceChildren();
  $('#deployment-empty').classList.toggle('hidden', deployments.length > 0);
  deployments.forEach((deployment) => {
    const row = document.createElement('tr');
    row.append(
      createCell(formatDate(deployment.created_at)),
      createCell(profileNames.get(deployment.wireless_profile_id) || deployment.plan?.profile?.name || 'Unknown'),
      createCell(deployment.operation),
      createCell(String(deployment.plan?.target_ids?.length ?? 0)),
      createCell(apNames.get(deployment.canary_access_point_id) || (deployment.canary_access_point_id ? shortHash(deployment.canary_access_point_id) : 'single target')),
      createCell(String(deployment.batch_size)),
    );
    const statusCell = document.createElement('td');
    statusCell.append(statusBadge(deployment.status));
    row.append(statusCell, createCell(formatDate(deployment.finished_at)));
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    actions.append(actionButton('Details', 'deployment-details', deployment.id));
    if (canWrite() && ['succeeded', 'failed', 'partial'].includes(deployment.status)) {
      actions.append(actionButton('Rollback', 'rollback-deployment', deployment.id, 'danger-safe'));
    }
    row.append(actions);
    body.append(row);
  });
}

async function loadCompliance() {
  const [assignments, aps, profiles] = await Promise.all([
    api('/api/v1/managed-ssids'),
    state.aps.length ? Promise.resolve(state.aps) : api('/api/v1/aps'),
    state.wirelessProfiles.length ? Promise.resolve(state.wirelessProfiles) : api('/api/v1/wireless-profiles'),
  ]);
  state.assignments = assignments;
  state.aps = aps;
  state.wirelessProfiles = profiles;
  const apNames = new Map(aps.map((ap) => [ap.id, ap.name || ap.address]));
  const profileNames = new Map(profiles.map((profile) => [profile.id, profile.name]));
  const body = $('#compliance-table-body');
  body.replaceChildren();
  $('#compliance-empty').classList.toggle('hidden', assignments.length > 0);
  assignments.forEach((assignment) => {
    const desired = assignment.desired_state || {};
    const row = document.createElement('tr');
    row.append(
      createCell(apNames.get(assignment.access_point_id) || assignment.access_point_id),
      createCell(profileNames.get(assignment.wireless_profile_id) || assignment.profile_name),
      createCell(desired.essid || assignment.profile_name),
      createCell(`r${assignment.profile_revision}`),
      createCell(String(desired.vlan_id ?? '—')),
      createCell(desired.security_mode || '—'),
    );
    const statusCell = document.createElement('td');
    statusCell.append(statusBadge(assignment.status));
    row.append(statusCell, createCell(formatDate(assignment.last_verified_at)));
    body.append(row);
  });
}

async function loadCredentials() {
  state.credentials = await api('/api/v1/credentials');
  const body = $('#credential-table-body');
  body.replaceChildren();
  state.credentials.forEach((profile) => {
    const row = document.createElement('tr');
    row.append(
      createCell(profile.name),
      createCell(profile.username),
      createCell(profile.preferred_protocol),
      createCell(profile.rest_tls_mode),
      createCell(`${profile.rest_port} / ${profile.ssh_port}`),
      createCell(formatDate(profile.updated_at)),
    );
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    if (canWrite()) actions.append(actionButton('Show password', 'reveal-credential', profile.id));
    if (canWrite()) actions.append(actionButton('Delete', 'delete-credential', profile.id, 'danger-button'));
    row.append(actions);
    body.append(row);
  });
  populateCredentialSelect();
}

const BACKUP_PROBLEM_TEXT = {
  never: 'No backup has been taken yet.',
  overdue: 'No successful backup for more than twice the schedule interval.',
  needs_trust: 'Approve this access point’s identity before it can be backed up.',
};
const CHANGE_SOURCE_TEXT = {
  baseline: 'First backup',
  unchanged: 'No change',
  manager: 'Changed by a manager deployment',
  external: 'Changed outside the manager',
};
const SCHEDULER_STALE_MS = 5 * 60 * 1000;

function backupProblemText(row) {
  if (row.state === 'failing') return row.last_failure_message || 'The last backup attempt failed.';
  return BACKUP_PROBLEM_TEXT[row.state] || '';
}

function setBadge(container, status, label) {
  const badge = statusBadge(status);
  if (label) badge.textContent = label;
  container.replaceChildren(badge);
}

function renderDashboardBackupHealth(health, rows) {
  const body = $('#dashboard-backup-body');
  body.replaceChildren();
  const problems = (rows || []).filter((row) => ['failing', 'overdue', 'never', 'needs_trust'].includes(row.state));
  problems.slice(0, 8).forEach((row) => {
    const tr = document.createElement('tr');
    const state = document.createElement('td');
    state.append(statusBadge(row.state));
    tr.append(createCell(row.name || row.address), state, createCell(formatDate(row.last_success_at)), createCell(backupProblemText(row)));
    body.append(tr);
  });
  $('#dashboard-backup-empty').classList.toggle('hidden', problems.length > 0);

  const summary = $('#backup-health-summary');
  summary.replaceChildren();
  if (!health) return;
  const scheduler = health.scheduler;
  appendMetric(summary, 'Schedule', scheduler.enabled ? `every ${scheduler.interval_hours} h${scheduler.stale ? ' — scheduler stalled' : ''}` : 'off');
  appendMetric(summary, 'Scheduler last ran', scheduler.enabled ? relativeTime(scheduler.last_tick_at) : '—');
  appendMetric(summary, 'Failed backups (24 h)', health.failures_24h);
  appendMetric(summary, 'Changed outside manager (7 d)', health.changed_outside_manager_7d);
  const offHost = health.off_host;
  appendMetric(summary, 'Off-host copy', offHost.enabled ? (offHost.failed ? `${offHost.failed} failing` : offHost.pending ? `${offHost.pending} pending` : 'up to date') : 'not configured');
}

async function loadBackups() {
  const [backups, aps, policy, status] = await Promise.all([
    api('/api/v1/backups'),
    state.aps.length ? Promise.resolve(state.aps) : api('/api/v1/aps'),
    api('/api/v1/backup-policy'),
    api('/api/v1/backup-status'),
  ]);
  state.backups = backups;
  state.aps = aps;
  state.backupPolicy = policy;
  state.backupStatus = status;
  renderBackupPolicy();
  renderOffHostSummary();
  renderBackupStatus();
  renderBackupTable();
}

function renderBackupPolicy() {
  const policy = state.backupPolicy;
  const form = $('#backup-policy-form');
  const admin = canWrite();
  // The page refreshes itself every few seconds; never overwrite what someone is editing.
  if (!form.contains(document.activeElement)) {
    const interval = $('#policy-interval');
    if (![...interval.options].some((option) => option.value === String(policy.interval_hours))) {
      const extra = new Option(`${policy.interval_hours} hours`, String(policy.interval_hours));
      interval.add(extra);
    }
    $('#policy-enabled').checked = policy.schedule_enabled;
    interval.value = String(policy.interval_hours);
  }
  ['#policy-enabled', '#policy-interval', '#policy-save'].forEach((selector) => { $(selector).disabled = !admin; });
  const lastTick = policy.scheduler_last_tick_at;
  const stale = policy.schedule_enabled && (!lastTick || Date.now() - new Date(lastTick).getTime() > SCHEDULER_STALE_MS);
  if (!policy.schedule_enabled) {
    setBadge($('#scheduler-badge'), 'disabled', 'off');
    $('#policy-status').textContent = 'Automatic backups are off. Backups happen only when you start one or before a deployment.';
  } else if (stale) {
    setBadge($('#scheduler-badge'), 'stale', 'scheduler stalled');
    $('#policy-status').textContent = `The scheduler last ran ${relativeTime(lastTick)}. Check that the worker container is running.`;
  } else {
    setBadge($('#scheduler-badge'), 'ok', 'running');
    $('#policy-status').textContent = `The scheduler last ran ${relativeTime(lastTick)}. Each access point is backed up about every ${policy.interval_hours} h, a few at a time.`;
  }
  const days = (policy.retention_per_ap * policy.interval_hours) / 24;
  const window = days >= 2 ? `about ${Math.round(days)} days` : `only about ${Math.round(days * 24)} hours`;
  $('#policy-retention').textContent = policy.schedule_enabled
    ? `History keeps the newest ${policy.retention_per_ap} backups per access point, which is ${window} at this interval. Raise BACKUP_RETENTION_PER_AP in .env to keep more.`
    : '';
  $('#policy-retention').classList.toggle('policy-warning', policy.schedule_enabled && days < 7);
}

function renderOffHostSummary() {
  const target = state.backupPolicy.export;
  const box = $('#offhost-summary');
  box.replaceChildren();
  $('#configure-export-button').disabled = !canWrite();
  if (!target.kind) {
    setBadge($('#offhost-badge'), 'disabled', 'not configured');
    appendMetric(box, 'Status', 'Backups stay on this appliance only');
    appendMetric(box, 'Why it matters', 'Losing this VM would lose them');
    return;
  }
  const where = target.kind === 'sftp'
    ? `sftp://${target.settings.username}@${target.settings.host}:${target.settings.port}/${target.settings.remote_dir}`
    : target.settings.path;
  if (!target.enabled) setBadge($('#offhost-badge'), 'disabled', 'paused');
  else if (target.failed) setBadge($('#offhost-badge'), 'failing', `${target.failed} failing`);
  else if (target.pending) setBadge($('#offhost-badge'), 'pending', `${target.pending} pending`);
  else setBadge($('#offhost-badge'), 'ok', 'up to date');
  appendMetric(box, 'Destination', where);
  appendMetric(box, 'Last copy', relativeTime(target.last_success_at));
  appendMetric(box, 'Pending / failing', `${target.pending} / ${target.failed}`);
  if (target.last_error) appendMetric(box, 'Last error', target.last_error);
}

function renderBackupStatus() {
  const body = $('#backup-status-body');
  body.replaceChildren();
  const admin = canWrite();
  state.backupStatus.forEach((row) => {
    const tr = document.createElement('tr');
    const stateCell = document.createElement('td');
    stateCell.append(statusBadge(row.state));
    tr.append(
      createCell(row.name ? `${row.name} (${row.address})` : row.address),
      stateCell,
      createCell(row.last_success_at ? `${formatDate(row.last_success_at)} · ${relativeTime(row.last_success_at)}` : '—'),
      createCell(row.next_due_at ? formatDate(row.next_due_at) : '—'),
      createCell(row.state === 'failing' ? backupProblemText(row) : '—'),
    );
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    if (admin) {
      actions.append(actionButton('Back up now', 'backup', row.access_point_id));
      actions.append(actionButton(row.backup_enabled ? 'Pause automatic' : 'Resume automatic', 'toggle-backup', row.access_point_id));
    }
    tr.append(actions);
    body.append(tr);
  });
}

function renderBackupTable() {
  const names = new Map(state.aps.map((ap) => [ap.id, ap.name || ap.address]));
  const body = $('#backup-table-body');
  const admin = canWrite();
  body.replaceChildren();
  state.backups.forEach((backup) => {
    const row = document.createElement('tr');
    const change = document.createElement('td');
    if (backup.change_source) {
      change.append(statusBadge(backup.change_source));
      if (backup.change_source === 'manager' || backup.change_source === 'external') {
        const counts = document.createElement('small');
        counts.className = 'change-counts';
        counts.textContent = ` +${backup.diff_added ?? 0} −${backup.diff_removed ?? 0}`;
        change.append(counts);
      }
    } else {
      change.textContent = '—';
    }
    const offHost = document.createElement('td');
    if (backup.export_status) {
      offHost.append(statusBadge(backup.export_status));
      if (backup.export_status === 'failed' && backup.export_error) offHost.title = backup.export_error;
    } else {
      offHost.textContent = '—';
    }
    row.append(
      createCell(names.get(backup.access_point_id) || backup.access_point_id),
      createCell(formatDate(backup.created_at)),
      createCell(backup.reason),
      change,
      offHost,
      createCell(backup.source_protocol),
      createCell(bytes(backup.plaintext_size)),
      createCell(shortHash(backup.plaintext_sha256), 'mono'),
    );
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    if (admin && backup.change_source !== 'baseline') actions.append(actionButton('Compare', 'diff-backup', backup.id));
    if (admin) actions.append(actionButton('Export', 'export-backup', backup.id));
    row.append(actions);
    body.append(row);
  });
}

async function handleBackupPolicySubmit(event) {
  event.preventDefault();
  $('#policy-error').textContent = '';
  try {
    state.backupPolicy = await api('/api/v1/backup-policy', {
      method: 'PUT',
      body: JSON.stringify({
        schedule_enabled: $('#policy-enabled').checked,
        interval_hours: Number($('#policy-interval').value),
      }),
    });
    showToast(state.backupPolicy.schedule_enabled ? 'Automatic backups saved.' : 'Automatic backups turned off.');
    await loadBackups();
  } catch (error) {
    $('#policy-error').textContent = error.message;
  }
}

async function openDiff(backupId) {
  const data = await api(`/api/v1/backups/${backupId}/diff`);
  const diff = data.diff;
  $('#diff-title').textContent = `${data.access_point.name || data.access_point.address} — what changed`;
  const meta = $('#diff-meta');
  meta.replaceChildren(
    detailTile('Earlier backup', formatDate(data.from_backup.created_at)),
    detailTile('Later backup', formatDate(data.to_backup.created_at)),
    detailTile('Cause', CHANGE_SOURCE_TEXT[data.change_source] || '—'),
    detailTile('Lines', `+${diff.added} −${diff.removed}`),
  );
  $('#diff-notice').textContent = data.notice;
  const summary = $('#diff-summary');
  summary.replaceChildren();
  diff.sections.forEach((section) => {
    const chip = document.createElement('span');
    chip.className = 'diff-chip';
    const name = document.createElement('strong');
    name.textContent = section.section;
    const plus = document.createElement('span');
    plus.className = 'plus';
    plus.textContent = `+${section.added}`;
    const minus = document.createElement('span');
    minus.className = 'minus';
    minus.textContent = `−${section.removed}`;
    const kind = document.createElement('small');
    kind.textContent = { added: 'new block', removed: 'removed block', both: 'modified' }[section.change] || '';
    chip.append(name, plus, minus, kind);
    summary.append(chip);
  });
  const body = $('#diff-body');
  body.replaceChildren();
  if (!diff.changed) {
    const none = document.createElement('p');
    none.className = 'muted';
    none.textContent = 'No differences in the compared configuration.';
    body.append(none);
  }
  diff.hunks.forEach((hunk) => {
    const box = document.createElement('div');
    box.className = 'diff-hunk';
    const title = document.createElement('div');
    title.className = 'diff-hunk-title';
    const heading = document.createElement('span');
    heading.textContent = hunk.section;
    const change = document.createElement('span');
    change.textContent = { added: 'new block', removed: 'removed block', both: 'modified' }[hunk.change] || '';
    title.append(heading, change);
    box.append(title);
    hunk.lines.forEach((line) => {
      const row = document.createElement('div');
      row.className = `diff-line ${line.type}`;
      const mark = document.createElement('span');
      mark.className = 'mark';
      mark.textContent = { add: '+', remove: '−', context: ' ', gap: '⋯' }[line.type] || ' ';
      const code = document.createElement('code');
      code.textContent = line.text;
      row.append(mark, code);
      box.append(row);
    });
    body.append(box);
  });
  if (diff.truncated) {
    const more = document.createElement('p');
    more.className = 'muted';
    more.textContent = 'This diff is long, so only the first changes are shown. The totals above cover everything.';
    body.append(more);
  }
  $('#diff-dialog').showModal();
}

async function waitForJob(jobId, { timeoutMs = 45000, intervalMs = 1000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const job = await api(`/api/v1/jobs/${jobId}`);
    if (job.status === 'succeeded' || job.status === 'failed') return job;
    if (Date.now() > deadline) throw new Error('The worker did not finish in time. Check the Jobs page and that the worker is running.');
    await new Promise((resolve) => window.setTimeout(resolve, intervalMs));
  }
}

function updateExportFields() {
  const sftp = $('#export-kind').value === 'sftp';
  $('#export-sftp-fields').classList.toggle('hidden', !sftp);
  $('#export-local-fields').classList.toggle('hidden', sftp);
  const key = $('#export-auth').value === 'key';
  $('#export-password-label').classList.toggle('hidden', key);
  $('#export-key-label').classList.toggle('hidden', !key);
}

function showExportHostKey(hostKey, { needsTrust }) {
  state.exportHostKey = hostKey;
  const fingerprint = $('#export-fingerprint');
  fingerprint.classList.toggle('hidden', !hostKey);
  fingerprint.textContent = hostKey ? hostKey.fingerprint : '';
  $('#export-hostkey-status').textContent = hostKey
    ? (needsTrust ? 'Compare this fingerprint with the one the server administrator gives you.' : 'Pinned. Uploads only go to a server presenting this exact key.')
    : 'No host key pinned yet.';
  $('#export-trust-row').classList.toggle('hidden', !(hostKey && needsTrust));
  $('#export-trust').checked = false;
}

function openExportDialog() {
  const target = state.backupPolicy.export;
  const settings = target.settings || {};
  $('#export-error').textContent = '';
  $('#export-result').textContent = '';
  $('#export-kind').value = target.kind || 'sftp';
  $('#export-enabled').checked = target.kind ? target.enabled : true;
  $('#export-host').value = settings.host || '';
  $('#export-port').value = settings.port || 22;
  $('#export-username').value = settings.username || '';
  $('#export-auth').value = settings.auth || 'password';
  $('#export-password').value = '';
  $('#export-key').value = '';
  $('#export-remote-dir').value = settings.remote_dir || 'aruba-manager-backups';
  $('#export-path').value = settings.path || '';
  $('#export-remove').classList.toggle('hidden', !target.kind);
  showExportHostKey(settings.host_key_line ? { line: settings.host_key_line, fingerprint: settings.host_key_fingerprint } : null, { needsTrust: false });
  updateExportFields();
  $('#export-dialog').showModal();
}

async function fetchExportHostKey() {
  $('#export-error').textContent = '';
  const host = $('#export-host').value.trim();
  if (!host) {
    $('#export-error').textContent = 'Enter the server host first.';
    return;
  }
  const button = $('#export-fetch-hostkey');
  button.disabled = true;
  $('#export-hostkey-status').textContent = 'Asking the worker to contact the server…';
  try {
    const job = await api('/api/v1/backup-policy/export/probe', {
      method: 'POST',
      body: JSON.stringify({ host, port: Number($('#export-port').value) || 22 }),
    });
    const done = await waitForJob(job.id);
    if (done.status !== 'succeeded' || !done.result.reachable) {
      throw new Error(done.error_message || done.result?.error || 'The server did not present an SSH host key.');
    }
    showExportHostKey({ line: done.result.host_key_line, fingerprint: done.result.fingerprint }, { needsTrust: true });
  } catch (error) {
    showExportHostKey(null, { needsTrust: false });
    $('#export-error').textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

function exportRequestBody() {
  const kind = $('#export-kind').value;
  const body = { kind, enabled: $('#export-enabled').checked, settings: {} };
  if (kind === 'local') {
    body.settings = { path: $('#export-path').value.trim() };
    return body;
  }
  if (!state.exportHostKey) throw new Error('Fetch and confirm the server host key first.');
  if (!$('#export-trust-row').classList.contains('hidden') && !$('#export-trust').checked) {
    throw new Error('Confirm that you checked the host key fingerprint.');
  }
  const auth = $('#export-auth').value;
  body.settings = {
    host: $('#export-host').value.trim(),
    port: Number($('#export-port').value) || 22,
    username: $('#export-username').value.trim(),
    auth,
    remote_dir: $('#export-remote-dir').value.trim(),
    host_key_line: state.exportHostKey.line,
  };
  const secret = auth === 'key' ? $('#export-key').value : $('#export-password').value;
  if (secret) body.secret = secret;
  return body;
}

async function saveExportTarget() {
  state.backupPolicy = await api('/api/v1/backup-policy/export', { method: 'PUT', body: JSON.stringify(exportRequestBody()) });
  return state.backupPolicy;
}

async function handleExportSubmit(event) {
  event.preventDefault();
  $('#export-error').textContent = '';
  try {
    await saveExportTarget();
    $('#export-dialog').close();
    showToast('Off-host copy saved.');
    await loadBackups();
  } catch (error) {
    $('#export-error').textContent = error.message;
  }
}

async function handleExportTest() {
  $('#export-error').textContent = '';
  $('#export-result').textContent = 'Saving, then asking the worker to write and remove a test file…';
  const button = $('#export-test');
  button.disabled = true;
  try {
    await saveExportTarget();
    const job = await api('/api/v1/backup-policy/export/test', { method: 'POST' });
    const done = await waitForJob(job.id);
    if (done.status !== 'succeeded') throw new Error(done.error_message || 'The test failed.');
    $('#export-result').textContent = 'Connection works: a test file was written and removed.';
    await loadBackups();
  } catch (error) {
    $('#export-result').textContent = '';
    $('#export-error').textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

async function handleExportRemove() {
  if (!window.confirm('Stop copying backups off this appliance and forget the saved destination? Copies already made are not deleted.')) return;
  try {
    await api('/api/v1/backup-policy/export', { method: 'DELETE' });
    $('#export-dialog').close();
    showToast('Off-host copy removed.');
    await loadBackups();
  } catch (error) {
    $('#export-error').textContent = error.message;
  }
}

async function loadJobs() {
  const [jobs, aps] = await Promise.all([
    api('/api/v1/jobs?limit=200'),
    state.aps.length ? Promise.resolve(state.aps) : api('/api/v1/aps'),
  ]);
  state.jobs = jobs;
  state.aps = aps;
  const apNames = new Map(aps.map((ap) => [ap.id, ap.name || ap.address]));
  const body = $('#job-table-body');
  body.replaceChildren();
  jobs.forEach((job) => {
    const row = document.createElement('tr');
    row.append(
      createCell(formatDate(job.created_at)),
      createCell(job.job_type),
      createCell(apNames.get(job.access_point_id) || job.access_point_id || 'deployment'),
    );
    const statusCell = document.createElement('td');
    statusCell.append(statusBadge(job.status));
    row.append(statusCell, createCell(String(job.attempts)));
    const detail = job.error_message || (Object.keys(job.result || {}).length ? JSON.stringify(job.result) : '—');
    row.append(createCell(detail));
    body.append(row);
  });
}

async function loadAudit() {
  state.audit = await api('/api/v1/audit?limit=300');
  const body = $('#audit-table-body');
  body.replaceChildren();
  state.audit.forEach((event) => {
    const row = document.createElement('tr');
    row.append(
      createCell(formatDate(event.created_at)),
      createCell(event.action),
      createCell(event.actor_user_id),
      createCell([event.object_type, event.object_id].filter(Boolean).join(': ')),
    );
    const outcome = document.createElement('td');
    outcome.append(statusBadge(event.success ? 'succeeded' : 'failed'));
    row.append(outcome, createCell(JSON.stringify(event.details || {})));
    body.append(row);
  });
}

function populateCredentialSelect() {
  const select = $('#ap-credential');
  select.replaceChildren();
  if (!state.credentials.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = 'Create a credential profile first';
    select.append(option);
    select.disabled = true;
    return;
  }
  select.disabled = false;
  state.credentials.forEach((profile) => {
    const option = document.createElement('option');
    option.value = profile.id;
    option.textContent = `${profile.name} (${profile.username})`;
    select.append(option);
  });
}

async function openAddApDialog() {
  try {
    if (!state.credentials.length) state.credentials = await api('/api/v1/credentials');
    populateCredentialSelect();
    $('#add-ap-error').textContent = '';
    $('#add-ap-dialog').showModal();
  } catch (error) {
    showToast(error.message, true);
  }
}

async function handleAddAp(event) {
  event.preventDefault();
  $('#add-ap-error').textContent = '';
  try {
    await api('/api/v1/aps', {
      method: 'POST',
      body: JSON.stringify({
        address: $('#ap-address').value.trim(),
        name: $('#ap-name').value.trim() || null,
        credential_profile_id: $('#ap-credential').value,
      }),
    });
    $('#add-ap-dialog').close();
    event.target.reset();
    showToast('AP imported. Identity probe queued.');
    await loadPage('aps');
  } catch (error) {
    $('#add-ap-error').textContent = error.message;
  }
}

async function handleCredential(event) {
  event.preventDefault();
  $('#credential-error').textContent = '';
  try {
    await api('/api/v1/credentials', {
      method: 'POST',
      body: JSON.stringify({
        name: $('#credential-name').value.trim(),
        username: $('#credential-username').value.trim(),
        password: $('#credential-password').value,
        preferred_protocol: $('#credential-protocol').value,
        rest_tls_mode: $('#credential-tls-mode').value,
        rest_port: Number($('#credential-rest-port').value),
        ssh_port: Number($('#credential-ssh-port').value),
      }),
    });
    $('#credential-dialog').close();
    event.target.reset();
    $('#credential-rest-port').value = '4343';
    $('#credential-ssh-port').value = '22';
    showToast('Credential profile encrypted and saved.');
    await loadPage('credentials');
  } catch (error) {
    $('#credential-error').textContent = error.message;
  }
}

function findAp(id) {
  return state.aps.find((ap) => ap.id === id);
}

function findWirelessProfile(id) {
  return state.wirelessProfiles.find((profile) => profile.id === id);
}

function openTrustDialog(ap) {
  $('#trust-ap-id').value = ap.id;
  $('#trust-error').textContent = '';
  const restAvailable = Boolean(ap.capabilities?.rest_reachable && ap.tls_fingerprint_sha256);
  const sshAvailable = Boolean(ap.capabilities?.ssh_reachable && ap.ssh_host_key_fingerprint);
  $('#trust-rest-row').classList.toggle('hidden', !restAvailable);
  $('#trust-ssh-row').classList.toggle('hidden', !sshAvailable);
  $('#trust-rest').checked = restAvailable;
  $('#trust-ssh').checked = !restAvailable && sshAvailable;
  $('#trust-rest-fingerprint').textContent = ap.tls_fingerprint_sha256 || 'Unavailable';
  $('#trust-rest-subject').textContent = [ap.tls_subject, ap.tls_issuer ? `Issuer: ${ap.tls_issuer}` : null].filter(Boolean).join(' · ');
  $('#trust-ssh-fingerprint').textContent = ap.ssh_host_key_fingerprint || 'Unavailable';
  $('#trust-ssh-algorithm').textContent = ap.capabilities?.ssh_host_key_algorithm || '';
  $('#trust-factory').checked = false;
  $('#trust-factory-row').classList.toggle('hidden', !sshAvailable);
  $('#trust-dialog').showModal();
}

async function handleTrust(event) {
  event.preventDefault();
  $('#trust-error').textContent = '';
  const ap = findAp($('#trust-ap-id').value);
  if (!ap) return;
  const factory = $('#trust-factory').checked;
  if (factory && $('#trust-rest').checked) {
    $('#trust-error').textContent = 'A factory-default access point is set up over SSH only: untick the REST certificate.';
    return;
  }
  try {
    await api(`/api/v1/aps/${ap.id}/trust`, {
      method: 'POST',
      body: JSON.stringify({
        trust_rest: $('#trust-rest').checked,
        rest_fingerprint_sha256: $('#trust-rest').checked ? ap.tls_fingerprint_sha256 : null,
        trust_ssh: $('#trust-ssh').checked,
        ssh_host_key_fingerprint: $('#trust-ssh').checked ? ap.ssh_host_key_fingerprint : null,
        factory_default: factory,
      }),
    });
    $('#trust-dialog').close();
    showToast(factory ? 'Identity approved. Setting the AP’s management password, then reading it.' : 'Identity approved. Authenticated discovery queued.');
    await loadPage('aps');
  } catch (error) {
    $('#trust-error').textContent = error.message;
  }
}

function identityRole(identity) {
  if (!identity || typeof identity.conductor !== 'boolean') return '—';
  return identity.conductor ? 'Conductor (virtual controller)' : 'Member';
}

function openDetails(ap) {
  $('#details-title').textContent = ap.name || ap.address;
  const grid = $('#details-grid');
  grid.replaceChildren();
  [
    ['Address', ap.address],
    ['Model', ap.model],
    ['Serial', ap.serial_number],
    ['Firmware', ap.firmware_version],
    ['OS family', ap.os_family],
    ['Management mode', ap.management_mode],
    ['Compatibility', ap.compatibility_status],
    ['Write eligible', ap.write_eligible ? 'yes' : 'no'],
    ['Catalog policy', ap.platform_catalog_version],
    ['Status', ap.status],
    ['Protocol', ap.active_protocol],
    ['REST fingerprint', ap.tls_fingerprint_sha256],
    ['SSH fingerprint', ap.ssh_host_key_fingerprint],
    ['Last seen', formatDate(ap.last_seen_at)],
    ['Last backup', formatDate(ap.last_backup_at)],
    ['Clients', String(ap.device_data?.client_count ?? 0)],
    ['WLANs', String(ap.device_data?.wlans?.length ?? 0)],
    ['AP class', (ap.device_data?.identity?.ap_classes || []).join(', ') || null],
    ['Role in cluster', identityRole(ap.device_data?.identity)],
    ['Cluster members', ap.device_data?.identity?.cluster_members ? String(ap.device_data.identity.cluster_members.length) : null],
    ['Config in sync', { true: 'yes', false: 'no' }[ap.device_data?.identity?.config_sync] ?? null],
    ['Virtual controller IP', ap.device_data?.identity?.vc_ip],
    ['Managed via', ap.device_data?.identity?.managed_via],
    ['Cluster config sync', ap.device_data?.identity?.swarm_state],
    ['Uptime', ap.device_data?.identity?.uptime],
    ['Last reboot cause', ap.device_data?.identity?.reboot_cause],
  ].forEach(([label, value]) => grid.append(detailTile(label, value)));
  $('#details-json').textContent = safeJson({
    capabilities: ap.capabilities,
    device_data: ap.device_data,
    compatibility_reason: ap.compatibility_reason,
    last_error: ap.last_error,
  });
  $('#details-dialog').showModal();
}

function resetWirelessForm() {
  $('#wireless-form').reset();
  $('#wireless-id').value = '';
  $('#wireless-name').disabled = false;
  $('#wireless-vlan').value = '110';
  $('#wireless-dtim').value = '1';
  $('#wireless-g-rate').value = '12';
  $('#wireless-a-rate').value = '12';
  $('#wireless-max-clients').value = '64';
  $('#wireless-enabled').checked = true;
  $('#wireless-dot11k').checked = true;
  $('#wireless-dot11v').checked = true;
  $('#wireless-security').value = 'wpa2-personal';
  $('#wireless-inactivity').value = '';
  $('#wireless-band').value = 'all';
  $('#wireless-broadcast-filter').value = 'arp';
  $('#wireless-error').textContent = '';
  state.editingWirelessProfile = null;
  updateWirelessConditionalFields();
}

const WIRELESS_PERSONAL = ['wpa2-personal', 'wpa3-personal', 'wpa2-wpa3-personal'];

function updateWirelessConditionalFields() {
  const security = $('#wireless-security').value;
  const passphraseRow = $('#wireless-passphrase-row');
  const authRow = $('#wireless-auth-server-row');
  const personal = WIRELESS_PERSONAL.includes(security);
  passphraseRow.classList.toggle('hidden', !personal);
  authRow.classList.toggle('hidden', security !== 'wpa2-enterprise');
  const passphraseRequired = personal && !(state.editingWirelessProfile && state.editingWirelessProfile.has_passphrase && WIRELESS_PERSONAL.includes(state.editingWirelessProfile.security_mode));
  $('#wireless-passphrase').required = passphraseRequired;
  $('#wireless-auth-server').required = security === 'wpa2-enterprise';
  $('#wireless-mdid-row').classList.toggle('hidden', !$('#wireless-dot11r').checked);
  $('#wireless-mdid').required = $('#wireless-dot11r').checked;
}

function openWirelessDialog(profile = null) {
  resetWirelessForm();
  state.editingWirelessProfile = profile;
  $('#wireless-dialog-title').textContent = profile ? `Edit ${profile.name}` : 'Create wireless profile';
  if (profile) {
    $('#wireless-id').value = profile.id;
    $('#wireless-name').value = profile.name;
    $('#wireless-name').disabled = true;
    $('#wireless-essid').value = profile.essid;
    $('#wireless-network-type').value = profile.network_type;
    $('#wireless-security').value = profile.security_mode;
    $('#wireless-passphrase').value = '';
    $('#wireless-passphrase').placeholder = profile.has_passphrase ? 'Stored securely; enter a value to rotate' : '8–63 approved characters';
    $('#wireless-auth-server').value = profile.auth_server || '';
    $('#wireless-vlan').value = String(profile.vlan_id);
    $('#wireless-band').value = profile.rf_band;
    $('#wireless-broadcast-filter').value = profile.broadcast_filter;
    $('#wireless-dtim').value = String(profile.dtim_period);
    $('#wireless-g-rate').value = String(profile.g_min_tx_rate);
    $('#wireless-a-rate').value = String(profile.a_min_tx_rate);
    $('#wireless-max-clients').value = String(profile.max_clients);
    $('#wireless-enabled').checked = profile.enabled;
    $('#wireless-hidden').checked = profile.hidden_ssid;
    $('#wireless-dot11k').checked = profile.dot11k;
    $('#wireless-dot11v').checked = profile.dot11v;
    $('#wireless-dot11r').checked = profile.dot11r;
    $('#wireless-mdid').value = profile.mdid ? String(profile.mdid) : '';
    $('#wireless-client-isolation').checked = profile.deny_inter_user_bridging;
    $('#wireless-local-routing').checked = profile.deny_local_routing;
    $('#wireless-mac-auth').checked = !!profile.mac_authentication;
    $('#wireless-advertise-ap-name').checked = !!profile.advertise_ap_name;
    $('#wireless-dmo').checked = !!profile.dynamic_multicast_optimization;
    $('#wireless-deny-intra-vlan').checked = !!profile.deny_intra_vlan;
    $('#wireless-inactivity').value = profile.inactivity_timeout ? String(profile.inactivity_timeout) : '';
  } else {
    $('#wireless-passphrase').placeholder = '8–63 approved characters';
  }
  updateWirelessConditionalFields();
  $$('#wireless-form input, #wireless-form select, #wireless-form button[type="submit"]').forEach((element) => {
    if (!canWrite()) element.disabled = true;
  });
  $$('[data-close="wireless"]').forEach((button) => { button.disabled = false; });
  $('#wireless-dialog').showModal();
}

function wirelessFormPayload() {
  const security = $('#wireless-security').value;
  const dot11r = $('#wireless-dot11r').checked;
  const payload = {
    essid: $('#wireless-essid').value.trim(),
    network_type: $('#wireless-network-type').value,
    security_mode: security,
    vlan_id: Number($('#wireless-vlan').value),
    rf_band: $('#wireless-band').value,
    enabled: $('#wireless-enabled').checked,
    hidden_ssid: $('#wireless-hidden').checked,
    broadcast_filter: $('#wireless-broadcast-filter').value,
    dtim_period: Number($('#wireless-dtim').value),
    g_min_tx_rate: Number($('#wireless-g-rate').value),
    a_min_tx_rate: Number($('#wireless-a-rate').value),
    max_clients: Number($('#wireless-max-clients').value),
    dot11k: $('#wireless-dot11k').checked,
    dot11v: $('#wireless-dot11v').checked,
    dot11r,
    deny_inter_user_bridging: $('#wireless-client-isolation').checked,
    deny_local_routing: $('#wireless-local-routing').checked,
    mac_authentication: $('#wireless-mac-auth').checked,
    advertise_ap_name: $('#wireless-advertise-ap-name').checked,
    dynamic_multicast_optimization: $('#wireless-dmo').checked,
    deny_intra_vlan: $('#wireless-deny-intra-vlan').checked,
  };
  const inactivity = $('#wireless-inactivity').value.trim();
  if (inactivity) payload.inactivity_timeout = Number(inactivity);
  else if (state.editingWirelessProfile) payload.clear_inactivity_timeout = true;
  if (!state.editingWirelessProfile) payload.name = $('#wireless-name').value.trim();
  if (WIRELESS_PERSONAL.includes(security)) {
    const passphrase = $('#wireless-passphrase').value;
    if (passphrase) payload.passphrase = passphrase;
  }
  if (security === 'wpa2-enterprise') payload.auth_server = $('#wireless-auth-server').value.trim();
  if (dot11r) payload.mdid = Number($('#wireless-mdid').value);
  else if (state.editingWirelessProfile) payload.clear_mdid = true;
  return payload;
}

async function handleWirelessProfile(event) {
  event.preventDefault();
  $('#wireless-error').textContent = '';
  const profileId = $('#wireless-id').value;
  try {
    const payload = wirelessFormPayload();
    await api(profileId ? `/api/v1/wireless-profiles/${profileId}` : '/api/v1/wireless-profiles', {
      method: profileId ? 'PATCH' : 'POST',
      body: JSON.stringify(payload),
    });
    $('#wireless-dialog').close();
    showToast(profileId ? 'Wireless desired state updated.' : 'Wireless profile created.');
    await loadPage('wireless');
  } catch (error) {
    $('#wireless-error').textContent = error.message;
  }
}

function selectedDeploymentTargets() {
  return $$('#deployment-targets input[type="checkbox"]:checked').map((input) => input.value);
}

function populateDeploymentProfileSelect(preselectedProfileId = null) {
  const select = $('#deployment-profile');
  select.replaceChildren();
  if (!state.wirelessProfiles.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = 'Create a wireless profile first';
    select.append(option);
    select.disabled = true;
    return;
  }
  select.disabled = false;
  state.wirelessProfiles.forEach((profile) => {
    const option = document.createElement('option');
    option.value = profile.id;
    option.textContent = `${profile.name} · ${profile.security_mode} · VLAN ${profile.vlan_id} · r${profile.revision}`;
    if (profile.id === preselectedProfileId) option.selected = true;
    select.append(option);
  });
}

function renderDeploymentTargets() {
  const container = $('#deployment-targets');
  container.replaceChildren();
  if (!state.aps.length) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = 'Import and discover an AP before planning a deployment.';
    container.append(p);
    return;
  }
  state.aps.forEach((ap) => {
    const label = document.createElement('label');
    label.className = 'target-choice';
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = ap.id;
    checkbox.disabled = !canWrite() || ap.status !== 'online' || !ap.write_eligible;
    const text = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = ap.name || ap.address;
    const small = document.createElement('small');
    small.textContent = `${ap.address} · ${ap.model || 'unknown model'} · ${ap.status} · ${ap.compatibility_status || 'rediscovery required'}`;
    text.append(strong, small);
    label.title = ap.compatibility_reason || '';
    const badge = statusBadge(ap.write_eligible ? 'supported' : (ap.compatibility_status || 'read_only'));
    label.append(checkbox, text, badge);
    container.append(label);
  });
}

function updateCanaryOptions() {
  const selected = selectedDeploymentTargets();
  const select = $('#deployment-canary');
  const current = select.value;
  select.replaceChildren();
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = selected.length > 1 ? 'Select required canary' : 'Not required for one AP';
  select.append(placeholder);
  selected.forEach((id) => {
    const ap = findAp(id);
    const option = document.createElement('option');
    option.value = id;
    option.textContent = ap?.name || ap?.address || id;
    select.append(option);
  });
  if (selected.includes(current)) select.value = current;
  else if (selected.length > 1) select.value = selected[0];
  select.disabled = selected.length <= 1 || !canWrite();
}

function invalidateDeploymentPreview() {
  state.deploymentPreview = null;
  state.deploymentPreviewSignature = null;
  $('#queue-deployment-button').disabled = true;
  $('#preview-status').className = 'status unknown';
  $('#preview-status').textContent = 'not run';
  $('#preview-summary').replaceChildren();
  const p = document.createElement('p');
  p.className = 'muted';
  p.textContent = 'Inputs changed. Run preview again before queueing.';
  $('#preview-summary').append(p);
  $('#preview-target-list').replaceChildren();
}

function deploymentRequest() {
  const targets = selectedDeploymentTargets();
  return {
    wireless_profile_id: $('#deployment-profile').value,
    operation: $('#deployment-operation').value,
    access_point_ids: targets,
    canary_access_point_id: targets.length > 1 ? ($('#deployment-canary').value || null) : null,
    batch_size: Number($('#deployment-batch-size').value),
  };
}

function deploymentRequestSignature(request) {
  return JSON.stringify(request);
}

function renderDeploymentPreview(preview) {
  const blocked = preview.targets.filter((target) => !target.deployable);
  const summary = $('#preview-summary');
  summary.replaceChildren();
  const p = document.createElement('p');
  p.textContent = blocked.length
    ? `${blocked.length} of ${preview.target_count} target(s) blocked. Nothing can be queued until every blocker is resolved.`
    : `${preview.target_count} target(s) passed preflight. Wave 0 is the canary; later targets are grouped by batch size ${preview.batch_size}.`;
  summary.append(p);

  const status = $('#preview-status');
  status.className = `status ${blocked.length ? 'failed' : 'succeeded'}`;
  status.textContent = blocked.length ? 'blocked' : 'ready';

  const container = $('#preview-target-list');
  container.replaceChildren();
  preview.targets.forEach((target) => {
    const card = document.createElement('article');
    card.className = `preview-target${target.deployable ? '' : ' blocked'}`;
    const header = document.createElement('div');
    header.className = 'preview-target-header';
    const title = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = target.access_point_name;
    const small = document.createElement('small');
    small.textContent = `${target.address} · ${target.role} · wave ${target.wave}${target.current_managed ? ' · manager-owned' : ''}${target.platform_status ? ` · ${target.platform_status.replaceAll('_', ' ')}` : ''}`;
    title.append(strong, small);
    header.append(title, statusBadge(target.deployable ? 'succeeded' : 'failed'));
    card.append(header);
    if (target.blocking_reason) {
      const reason = document.createElement('p');
      reason.className = 'blocking-reason';
      reason.textContent = target.blocking_reason;
      card.append(reason);
    }
    (target.compatibility_warnings || []).forEach((message) => {
      const warning = document.createElement('p');
      warning.className = 'fine-print';
      warning.textContent = `Compatibility note: ${message}`;
      card.append(warning);
    });
    const diff = document.createElement('pre');
    diff.className = 'diff-block';
    diff.textContent = target.diff || '(no configuration delta)';
    card.append(diff);
    container.append(card);
  });
  $('#queue-deployment-button').disabled = blocked.length > 0 || !canWrite();
}

async function openDeploymentDialog(preselectedProfileId = null) {
  try {
    const [profiles, aps] = await Promise.all([
      state.wirelessProfiles.length ? Promise.resolve(state.wirelessProfiles) : api('/api/v1/wireless-profiles'),
      state.aps.length ? Promise.resolve(state.aps) : api('/api/v1/aps'),
    ]);
    state.wirelessProfiles = profiles;
    state.aps = aps;
    $('#deployment-form').reset();
    $('#deployment-batch-size').value = '5';
    $('#deployment-auto-rollback').checked = true;
    $('#deployment-error').textContent = '';
    populateDeploymentProfileSelect(preselectedProfileId);
    renderDeploymentTargets();
    updateCanaryOptions();
    invalidateDeploymentPreview();
    $('#deployment-dialog').showModal();
  } catch (error) {
    showToast(error.message, true);
  }
}

async function previewDeployment() {
  $('#deployment-error').textContent = '';
  const request = deploymentRequest();
  if (!request.wireless_profile_id) {
    $('#deployment-error').textContent = 'Select a wireless profile.';
    return;
  }
  if (!request.access_point_ids.length) {
    $('#deployment-error').textContent = 'Select at least one target AP.';
    return;
  }
  if (request.access_point_ids.length > 1 && !request.canary_access_point_id) {
    $('#deployment-error').textContent = 'Select a canary AP for a multi-target deployment.';
    return;
  }
  try {
    const preview = await api('/api/v1/deployments/preview', {
      method: 'POST',
      body: JSON.stringify(request),
    });
    state.deploymentPreview = preview;
    state.deploymentPreviewSignature = deploymentRequestSignature(request);
    renderDeploymentPreview(preview);
  } catch (error) {
    state.deploymentPreview = null;
    state.deploymentPreviewSignature = null;
    $('#queue-deployment-button').disabled = true;
    $('#preview-status').className = 'status failed';
    $('#preview-status').textContent = 'failed';
    $('#deployment-error').textContent = error.message;
  }
}

async function handleDeploymentSubmit(event) {
  event.preventDefault();
  $('#deployment-error').textContent = '';
  const request = deploymentRequest();
  const signature = deploymentRequestSignature(request);
  if (!state.deploymentPreview || signature !== state.deploymentPreviewSignature) {
    $('#deployment-error').textContent = 'Run a fresh preview for the current inputs before queueing.';
    return;
  }
  if (state.deploymentPreview.targets.some((target) => !target.deployable)) {
    $('#deployment-error').textContent = 'The preview contains blocking failures.';
    return;
  }
  const autoRollback = $('#deployment-auto-rollback').checked;
  const confirmed = window.confirm(
    `Queue ${request.operation} for ${request.access_point_ids.length} AP(s)? `
    + `${autoRollback ? 'Automatic rollback is enabled.' : 'Automatic rollback is DISABLED.'}`,
  );
  if (!confirmed) return;
  try {
    const deployment = await api('/api/v1/deployments', {
      method: 'POST',
      body: JSON.stringify({ ...request, auto_rollback: autoRollback }),
    });
    $('#deployment-dialog').close();
    showToast(`Deployment ${shortHash(deployment.id)} queued.`);
    await loadPage('deployments');
  } catch (error) {
    $('#deployment-error').textContent = error.message;
  }
}

async function openDeploymentDetails(id) {
  try {
    const deployment = await api(`/api/v1/deployments/${id}`);
    state.currentDeployment = deployment;
    const apNames = new Map(state.aps.map((ap) => [ap.id, ap.name || ap.address]));
    const profile = findWirelessProfile(deployment.wireless_profile_id);
    $('#deployment-details-title').textContent = `${deployment.operation} · ${profile?.name || deployment.plan?.profile?.name || shortHash(deployment.id)}`;
    const grid = $('#deployment-details-grid');
    grid.replaceChildren();
    [
      ['Deployment ID', deployment.id],
      ['Status', deployment.status],
      ['Profile revision', `r${deployment.profile_revision}`],
      ['Operation', deployment.operation],
      ['Targets', String(deployment.targets.length)],
      ['Canary', apNames.get(deployment.canary_access_point_id) || 'single target'],
      ['Batch size', String(deployment.batch_size)],
      ['Auto rollback', deployment.auto_rollback ? 'enabled' : 'disabled'],
      ['Created', formatDate(deployment.created_at)],
      ['Started', formatDate(deployment.started_at)],
      ['Finished', formatDate(deployment.finished_at)],
      ['Last error', deployment.last_error || '—'],
    ].forEach(([label, value]) => grid.append(detailTile(label, value)));

    const body = $('#deployment-target-table-body');
    body.replaceChildren();
    deployment.targets.forEach((target) => {
      const row = document.createElement('tr');
      row.append(
        createCell(String(target.order_index + 1)),
        createCell(apNames.get(target.access_point_id) || target.access_point_id),
        createCell(`${target.role} / ${target.wave}`),
      );
      const statusCell = document.createElement('td');
      statusCell.append(statusBadge(target.status));
      row.append(
        statusCell,
        createCell(target.protocol),
        createCell([target.pre_backup_id ? 'pre' : null, target.post_backup_id ? 'post' : null, target.rollback_backup_id ? 'rollback' : null].filter(Boolean).join(', ') || '—'),
        createCell(target.error_message || target.error_code || '—'),
      );
      const previewCell = document.createElement('td');
      const button = actionButton('Show', 'show-target-preview', target.id);
      button.dataset.deploymentId = deployment.id;
      previewCell.append(button);
      row.append(previewCell);
      body.append(row);
    });
    $('#deployment-verification-json').textContent = safeJson({
      plan: deployment.plan,
      targets: deployment.targets.map((target) => ({
        access_point_id: target.access_point_id,
        status: target.status,
        verification: target.verification,
        error_code: target.error_code,
        error_message: target.error_message,
      })),
    });
    const rollback = $('#deployment-rollback-button');
    rollback.dataset.id = deployment.id;
    rollback.classList.toggle('hidden', !canWrite() || !['succeeded', 'failed', 'partial'].includes(deployment.status));
    $('#deployment-details-dialog').showModal();
  } catch (error) {
    showToast(error.message, true);
  }
}

async function queueRollback(id) {
  const deployment = state.deployments.find((item) => item.id === id) || state.currentDeployment;
  const label = deployment?.plan?.profile?.name || shortHash(id);
  if (!window.confirm(`Queue rollback for deployment ${label}? Changed targets will be processed in reverse order.`)) return;
  await api(`/api/v1/deployments/${id}/rollback`, { method: 'POST' });
  if ($('#deployment-details-dialog').open) $('#deployment-details-dialog').close();
  showToast('Rollback queued.');
  await loadPage('deployments');
}

async function exportBackup(id) {
  const headers = new Headers({ 'X-CSRF-Token': state.csrf });
  const response = await fetch(`/api/v1/backups/${id}/export`, {
    method: 'POST',
    headers,
    credentials: 'same-origin',
  });
  if (!response.ok) {
    let detail = 'Backup export failed';
    try {
      detail = formatApiDetail((await response.json()).detail || detail);
    } catch (_) {
      // Preserve generic message.
    }
    throw new Error(detail);
  }
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') || '';
  const match = disposition.match(/filename="([^"]+)"/i);
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = match ? match[1] : `aruba-backup-${id}.cfg`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

// ---------------------------------------------------------------------------
// Diagnostics: health findings and support bundles
// ---------------------------------------------------------------------------

const SEVERITY_ORDER = { critical: 0, warning: 1, info: 2, ok: 3 };
const HEALTH_TEXT = { critical: 'critical', warning: 'needs attention', info: 'notes only', ok: 'healthy' };

async function loadDiagnostics() {
  state.diagnostics = await api('/api/v1/diagnostics');
  renderDiagnostics();
}

function healthBadge(worst) {
  const badge = statusBadge(worst);
  badge.textContent = HEALTH_TEXT[worst] || worst;
  return badge;
}

function renderDiagnostics() {
  const data = state.diagnostics;
  const admin = canWrite();
  $('#diag-summary').replaceChildren(
    detailTile('Critical', String(data.counts.critical)),
    detailTile('Needs attention', String(data.counts.warning)),
    detailTile('Notes only', String(data.counts.info)),
    detailTile('Healthy', String(data.counts.ok)),
  );
  const body = $('#diag-table-body');
  body.replaceChildren();
  const rows = [...data.access_points].sort(
    (a, b) => (SEVERITY_ORDER[a.worst] - SEVERITY_ORDER[b.worst]) || String(a.name || a.address).localeCompare(String(b.name || b.address)),
  );
  if (!rows.length) {
    const tr = document.createElement('tr');
    const td = createCell('No access points yet. Add one on the Access Points page.');
    td.colSpan = 5;
    tr.append(td);
    body.append(tr);
  }
  rows.forEach((row) => {
    const tr = document.createElement('tr');
    const health = document.createElement('td');
    health.append(healthBadge(row.worst));
    const top = document.createElement('td');
    top.className = 'top-finding';
    if (row.findings.length) {
      const title = document.createElement('span');
      title.textContent = row.findings[0].title;
      top.append(title);
      if (row.findings.length > 1) {
        const more = document.createElement('small');
        more.textContent = `and ${row.findings.length - 1} more`;
        top.append(more);
      }
    } else {
      top.textContent = 'Nothing to report';
    }
    const bundle = document.createElement('td');
    if (row.collecting) {
      bundle.append(statusBadge('running'));
      bundle.append(document.createTextNode(row.collecting.status === 'queued' ? ' waiting for the worker' : ' collecting now'));
    } else if (row.last_bundle) {
      bundle.append(statusBadge(row.last_bundle.state));
      const when = document.createElement('small');
      when.className = 'change-counts';
      when.textContent = ` ${row.last_bundle.profile === 'full' ? 'full' : 'snapshot'} · ${relativeTime(row.last_bundle.created_at)}`;
      bundle.append(when);
    } else {
      bundle.textContent = 'none yet';
    }
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    actions.append(actionButton('Details', 'diag-details', row.access_point_id));
    if (admin && !row.collecting) actions.append(actionButton('Collect snapshot', 'diag-collect-snapshot', row.access_point_id));
    tr.append(createCell(row.name ? `${row.name} (${row.address})` : row.address), health, top, bundle, actions);
    body.append(tr);
  });
}

function renderFindings(container, findings) {
  container.replaceChildren();
  if (!findings.length) {
    const none = document.createElement('p');
    none.className = 'muted';
    none.textContent = 'Nothing to report from the data the manager holds. That is not proof the AP is healthy: it only reflects what was last read and what the manager itself observed.';
    container.append(none);
    return;
  }
  findings.forEach((finding) => {
    const box = document.createElement('div');
    box.className = 'finding';
    const head = document.createElement('div');
    head.className = 'finding-head';
    const title = document.createElement('strong');
    title.textContent = finding.title;
    head.append(statusBadge(finding.severity), title);
    const detail = document.createElement('p');
    detail.textContent = finding.detail;
    box.append(head, detail);
    if (finding.evidence) {
      const evidence = document.createElement('code');
      evidence.textContent = finding.evidence;
      box.append(evidence);
    }
    container.append(box);
  });
}

async function openDiagnosticsDialog(apId) {
  const row = state.diagnostics?.access_points.find((item) => item.access_point_id === apId);
  if (!row) return;
  state.diagAp = row;
  $('#diag-title').textContent = row.name ? `${row.name} (${row.address})` : row.address;
  $('#diag-meta').replaceChildren(
    detailTile('Model', row.model || '—'),
    detailTile('Firmware', row.firmware_version || '—'),
    detailTile('Status', row.status.replaceAll('_', ' ')),
    detailTile('Last contact', row.last_seen_at ? `${formatDate(row.last_seen_at)} · ${relativeTime(row.last_seen_at)}` : 'never'),
  );
  renderFindings($('#diag-findings'), row.findings);
  const admin = canWrite();
  $('#diag-collect-row').classList.toggle('hidden', !admin);
  const busy = Boolean(row.collecting);
  $('#diag-collect-snapshot').disabled = busy;
  $('#diag-collect-full').disabled = busy;
  const retention = state.diagnostics.retention_per_ap;
  $('#diag-collect-note').textContent = busy
    ? 'A collection for this access point is already queued or running.'
    : `The quick snapshot takes seconds. The full bundle also runs show tech-support, which can take several minutes. The worker handles one job at a time, so backups and deployments wait while it runs. The newest ${retention} bundles per access point are kept.`;
  const bundles = await api(`/api/v1/diagnostics/bundles?ap_id=${encodeURIComponent(apId)}`);
  const body = $('#diag-bundle-body');
  body.replaceChildren();
  if (!bundles.length) {
    const tr = document.createElement('tr');
    const td = createCell('No support bundle has been collected from this access point yet.');
    td.colSpan = 6;
    tr.append(td);
    body.append(tr);
  }
  state.diagBundles = bundles;
  bundles.forEach((bundle) => {
    const tr = document.createElement('tr');
    const result = document.createElement('td');
    result.append(statusBadge(bundle.state));
    const ok = bundle.commands.filter((item) => item.status === 'ok').length;
    const actions = document.createElement('td');
    actions.className = 'row-actions';
    if (admin) {
      actions.append(actionButton('Open', 'bundle-open', bundle.id));
      actions.append(actionButton('Delete', 'bundle-delete', bundle.id, 'danger-button'));
    } else {
      actions.textContent = 'Administrator only';
    }
    tr.append(
      createCell(`${formatDate(bundle.created_at)} · ${relativeTime(bundle.created_at)}`),
      createCell(bundle.profile === 'full' ? 'Full support bundle' : 'Quick snapshot'),
      result,
      createCell(`${ok} of ${bundle.commands.length} succeeded`),
      createCell(bytes(bundle.plaintext_size)),
      actions,
    );
    body.append(tr);
  });
  $('#diag-dialog').showModal();
}

async function collectDiagnostics(apId, profile) {
  if (profile === 'full' && !window.confirm(
    'A full support bundle runs show tech-support on the access point, which can take several minutes and loads the AP while it runs. '
    + 'The worker handles one job at a time, so other jobs (backups, deployments) wait until it finishes. Continue?',
  )) return;
  await api(`/api/v1/aps/${apId}/diagnostics`, { method: 'POST', body: JSON.stringify({ profile }) });
  showToast(profile === 'full' ? 'Full support bundle queued. This page shows progress.' : 'Quick snapshot queued. This page shows progress.');
  closeDialog('diag');
  await loadPage('diagnostics');
}

function openBundle(bundleId) {
  const bundle = (state.diagBundles || []).find((item) => item.id === bundleId);
  if (!bundle) return;
  state.bundle = bundle;
  const ap = state.diagAp;
  $('#bundle-title').textContent = `${ap?.name || ap?.address || 'Access point'} — ${bundle.profile === 'full' ? 'full support bundle' : 'quick snapshot'}`;
  $('#bundle-meta').replaceChildren(
    detailTile('Collected', formatDate(bundle.created_at)),
    detailTile('Over', bundle.source_protocol.toUpperCase()),
    detailTile('Model / firmware', `${bundle.model || '—'} / ${bundle.firmware_version || '—'}`),
    detailTile('Stored', `${bytes(bundle.plaintext_size)} of output, ${bytes(bundle.stored_size)} encrypted`),
  );
  const body = $('#bundle-command-body');
  body.replaceChildren();
  bundle.commands.forEach((item) => {
    const tr = document.createElement('tr');
    const result = document.createElement('td');
    result.append(statusBadge(item.status));
    const view = document.createElement('td');
    if (item.bytes > 0) {
      const button = actionButton('View', 'bundle-view', bundle.id);
      button.dataset.command = item.command;
      view.append(button);
    }
    const code = document.createElement('td');
    const name = document.createElement('code');
    name.textContent = item.command;
    code.append(name);
    tr.append(code, result, createCell(bytes(item.bytes)), createCell(item.seconds == null ? '—' : `${item.seconds} s`), createCell(item.message || '—'), view);
    body.append(tr);
  });
  $('#bundle-output').classList.add('hidden');
  $('#bundle-output').textContent = '';
  $('#bundle-output-note').textContent = 'Choose View to read a command\'s output here. Secrets are masked on screen and in the default download.';
  closeDialog('diag');
  $('#bundle-dialog').showModal();
}

async function viewBundleOutput(bundleId, command) {
  const data = await api(`/api/v1/diagnostics/bundles/${bundleId}/view?command=${encodeURIComponent(command)}`);
  const pre = $('#bundle-output');
  pre.textContent = data.text || '(no output)';
  pre.classList.remove('hidden');
  pre.scrollTop = 0;
  const shown = data.truncated_view ? `First ${data.lines_shown} of ${data.lines_total} lines shown; download the file for the rest. ` : '';
  $('#bundle-output-note').textContent = `${command}: ${shown}${data.masked_lines} line(s) masked. ${data.notice}`;
}

async function downloadBundle(bundleId, mode) {
  if (mode === 'raw' && !window.confirm(
    'The raw file contains everything the access point printed, including secrets such as keys and password hashes. '
    + 'Treat it as confidential. This download is recorded in the audit log. Continue?',
  )) return;
  const response = await api(`/api/v1/diagnostics/bundles/${bundleId}/export`, { method: 'POST', body: JSON.stringify({ mode }) });
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') || '';
  const match = disposition.match(/filename="([^"]+)"/i);
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = match ? match[1] : `aruba-diagnostics-${bundleId}.txt`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  showToast(mode === 'raw' ? 'Raw bundle downloaded (contains secrets).' : 'Masked bundle downloaded. Read it before sharing.');
}

async function deleteBundle(bundleId) {
  if (!window.confirm('Delete this support bundle? This cannot be undone.')) return;
  await api(`/api/v1/diagnostics/bundles/${bundleId}`, { method: 'DELETE' });
  showToast('Support bundle deleted.');
  closeDialog('diag');
  await loadPage('diagnostics');
}

async function guarded(task) {
  try {
    await task();
  } catch (error) {
    showToast(error.message, true);
  }
}

async function handleTableAction(event) {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const { action, id } = button.dataset;
  try {
    const ap = findAp(id);
    if (action === 'details' && ap) openDetails(ap);
    if (action === 'ssh' && ap) await openSshDialog(ap);
    if (action === 'settings' && ap) { nc.apId = ap.id; nc.loadedFor = null; nc.renderedKey = ''; await loadPage('netsvc'); }
    if (action === 'trust' && ap) openTrustDialog(ap);
    if (action === 'backup') {
      await api(`/api/v1/aps/${id}/backup`, { method: 'POST' });
      showToast('Configuration backup queued.');
      await loadPage('jobs');
    }
    if (action === 'reprobe') {
      await api(`/api/v1/aps/${id}/reprobe`, { method: 'POST' });
      showToast('Identity reprobe queued.');
      await loadPage('aps');
    }
    if (action === 'delete-ap' && window.confirm('Delete this AP and its stored backups? APs with managed SSIDs or deployment history are protected from deletion.')) {
      await api(`/api/v1/aps/${id}`, { method: 'DELETE' });
      showToast('Access point deleted.');
      await loadPage('aps');
    }
    if (action === 'reveal-credential') openRevealDialog(id);
    if (action === 'delete-credential' && window.confirm('Delete this unused credential profile?')) {
      await api(`/api/v1/credentials/${id}`, { method: 'DELETE' });
      showToast('Credential profile deleted.');
      await loadPage('credentials');
    }
    if (action === 'diff-backup') await openDiff(id);
    if (action === 'diag-details') await openDiagnosticsDialog(id);
    if (action === 'diag-collect-snapshot') await collectDiagnostics(id, 'snapshot');
    if (action === 'bundle-open') openBundle(id);
    if (action === 'bundle-view') await viewBundleOutput(id, button.dataset.command);
    if (action === 'bundle-delete') await deleteBundle(id);
    if (action === 'toggle-backup') {
      const row = state.backupStatus.find((item) => item.access_point_id === id);
      await api(`/api/v1/aps/${id}/backup-enabled`, { method: 'PUT', body: JSON.stringify({ enabled: !row?.backup_enabled }) });
      showToast(row?.backup_enabled ? 'Automatic backups paused for this access point.' : 'Automatic backups resumed.');
      await loadBackups();
    }
    if (action === 'export-backup') {
      await exportBackup(id);
      showToast('Backup exported.');
    }
    if (action === 'edit-wireless') {
      const profile = findWirelessProfile(id) || await api(`/api/v1/wireless-profiles/${id}`);
      openWirelessDialog(profile);
    }
    if (action === 'deploy-wireless') await openDeploymentDialog(id);
    if (action === 'delete-wireless' && window.confirm('Delete this unused desired-state profile? Profiles with assignments or deployment history are protected.')) {
      await api(`/api/v1/wireless-profiles/${id}`, { method: 'DELETE' });
      showToast('Wireless profile deleted.');
      await loadPage('wireless');
    }
    if (action === 'deployment-details') await openDeploymentDetails(id);
    if (action === 'rollback-deployment') await queueRollback(id);
    if (action === 'show-target-preview') {
      const target = state.currentDeployment?.targets?.find((item) => item.id === id);
      if (target) {
        $('#deployment-verification-json').textContent = `${target.preview_diff || '(no preview diff)'}\n\n${safeJson({ verification: target.verification, error_code: target.error_code, error_message: target.error_message })}`;
      }
    }
  } catch (error) {
    showToast(error.message, true);
  }
}

function openPasswordDialog(required = false) {
  $('#password-error').textContent = '';
  $('#bootstrap-password-note').classList.toggle('hidden', !required);
  $('#password-close').classList.toggle('hidden', required);
  $('#password-cancel').classList.toggle('hidden', required);
  $('#password-dialog').showModal();
}

async function handlePasswordChange(event) {
  event.preventDefault();
  $('#password-error').textContent = '';
  const next = $('#new-password').value;
  if (next !== $('#confirm-password').value) {
    $('#password-error').textContent = 'New password confirmation does not match.';
    return;
  }
  try {
    const data = await api('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({
        current_password: $('#current-password').value,
        new_password: next,
      }),
    });
    state.user = data.user;
    state.csrf = data.csrf_token;
    $('#current-user').textContent = `${state.user.username} · ${state.user.role}`;
    $('#password-dialog').close();
    event.target.reset();
    showToast('Password changed and all prior sessions revoked.');
    await loadPage('dashboard');
  } catch (error) {
    $('#password-error').textContent = error.message;
  }
}

/* SSH to an AP: the exact command, a link for the user's own SSH client, the host key to compare, and Show password.
 * Values that end up in a command line or an ssh:// link are checked first: a user name or host that starts with "-" or holds
 * unusual characters could be read as an option by the client, so no link or command is offered for those. */
const SSH_USER = /^[A-Za-z0-9_.][A-Za-z0-9_.@-]{0,63}$/;
const SSH_HOST = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:]{2,39})$/;

function sshTarget(address, port, username) {
  const portNumber = Number(port);
  const valid = SSH_USER.test(username || '') && SSH_HOST.test(address || '') && Number.isInteger(portNumber) && portNumber >= 1 && portNumber <= 65535;
  if (!valid) return null;
  const host = address.includes(':') ? `[${address}]` : address;
  return {
    command: `ssh${portNumber === 22 ? '' : ` -p ${portNumber}`} ${username}@${address}`,
    link: `ssh://${encodeURIComponent(username)}@${host}${portNumber === 22 ? '' : `:${portNumber}`}`,
  };
}

async function openSshDialog(ap) {
  if (!state.credentials.length) state.credentials = await api('/api/v1/credentials');
  const profile = state.credentials.find((item) => item.id === ap.credential_profile_id);
  const port = profile ? profile.ssh_port : 22;
  const target = profile ? sshTarget(ap.address, port, profile.username) : null;
  $('#ssh-lead').textContent = `${ap.name || ap.address}. The login is the one in the credential profile "${profile ? profile.name : 'unknown'}".`;
  const tiles = $('#ssh-tiles');
  tiles.replaceChildren(
    detailTile('Address', ap.address),
    detailTile('Port', String(port)),
    detailTile('User name', profile ? profile.username : '—'),
    detailTile('Host key (SHA-256)', ap.ssh_host_key_fingerprint ? `${ap.ssh_host_key_fingerprint}${ap.ssh_trusted_at ? ' (trusted)' : ' (not trusted yet)'}` : 'not read yet'),
  );
  $('#ssh-command').textContent = target ? target.command : '';
  $('#ssh-note').textContent = target ? '' : 'The user name or address has unusual characters, so no command or link is offered. Type the connection yourself.';
  $('#ssh-copy').disabled = !target;
  $('#ssh-open').disabled = !target;
  $('#ssh-open').dataset.link = target ? target.link : '';
  $('#ssh-password').dataset.profile = profile ? profile.id : '';
  $('#ssh-password').disabled = !profile;
  $('#ssh-dialog').showModal();
}

let revealTimer = null;

function clearReveal() {
  window.clearTimeout(revealTimer);
  $('#reveal-secret').textContent = '';
  $('#reveal-username').textContent = '';
  $('#reveal-password').value = '';
  $('#reveal-result').classList.add('hidden');
}

function openRevealDialog(id) {
  const profile = state.credentials.find((item) => item.id === id);
  if (!profile) return;
  clearReveal();
  $('#reveal-id').value = id;
  $('#reveal-error').textContent = '';
  $('#reveal-lead').textContent = `Profile "${profile.name}". Type your own password to show the device password stored for it. This is recorded in the audit log.`;
  $('#reveal-dialog').showModal();
}

async function handleReveal(event) {
  event.preventDefault();
  $('#reveal-error').textContent = '';
  try {
    const result = await api(`/api/v1/credentials/${$('#reveal-id').value}/reveal`, {
      method: 'POST',
      body: JSON.stringify({ current_password: $('#reveal-password').value }),
    });
    $('#reveal-password').value = '';
    $('#reveal-username').textContent = result.username;
    $('#reveal-secret').textContent = result.password;
    $('#reveal-result').classList.remove('hidden');
    window.clearTimeout(revealTimer);
    revealTimer = window.setTimeout(clearReveal, 30000);
  } catch (error) {
    $('#reveal-error').textContent = error.message;
  }
}

async function copyRevealed() {
  const text = $('#reveal-secret').textContent;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast('Password copied.');
  } catch (_) {
    const range = document.createRange();
    range.selectNodeContents($('#reveal-secret'));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    showToast('Selected: press Ctrl+C to copy.');
  }
}

function closeDialog(name) {
  const dialog = $(`#${name}-dialog`);
  if (name === 'reveal') clearReveal();
  if (name === 'rsecret') Radius.clearSecret();
  if (name === 'rdform') Radius.clearForm();
  if (dialog?.open) dialog.close();
}

function startPolling() {
  if (state.pollTimer) window.clearInterval(state.pollTimer);
  state.pollTimer = window.setInterval(() => {
    if (state.user && !state.user.must_change_password && !$('dialog[open]')) {
      loadPage(state.page, true);
    }
  }, 8000);
}

function handleContextAction() {
  const action = $('#context-action-button').dataset.contextAction;
  if (action === 'add-ap') openAddApDialog();
  if (action === 'add-wireless') openWirelessDialog();
  if (action === 'add-deployment') openDeploymentDialog();
}

function wireEvents() {
  $('#login-form').addEventListener('submit', handleLogin);
  $('#logout-button').addEventListener('click', logout);
  $('#nav').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-page]');
    if (button) loadPage(button.dataset.page);
  });
  $$('[data-nav]').forEach((button) => button.addEventListener('click', () => loadPage(button.dataset.nav)));
  $('#context-action-button').addEventListener('click', handleContextAction);
  $$('[data-open="add-ap"]').forEach((button) => button.addEventListener('click', openAddApDialog));
  $('#add-credential-button').addEventListener('click', () => {
    $('#credential-error').textContent = '';
    $('#credential-dialog').showModal();
  });
  $('#add-wireless-button').addEventListener('click', () => openWirelessDialog());
  $('#add-deployment-button').addEventListener('click', () => openDeploymentDialog());
  $('#change-password-button').addEventListener('click', () => openPasswordDialog(false));
  $('#refresh-jobs-button').addEventListener('click', () => loadPage('jobs'));
  $('#refresh-diagnostics-button').addEventListener('click', () => loadPage('diagnostics'));
  $('#diag-collect-snapshot').addEventListener('click', () => guarded(() => collectDiagnostics(state.diagAp.access_point_id, 'snapshot')));
  $('#diag-collect-full').addEventListener('click', () => guarded(() => collectDiagnostics(state.diagAp.access_point_id, 'full')));
  $('#bundle-download-masked').addEventListener('click', () => guarded(() => downloadBundle(state.bundle.id, 'masked')));
  $('#bundle-download-raw').addEventListener('click', () => guarded(() => downloadBundle(state.bundle.id, 'raw')));
  $('#refresh-compliance-button').addEventListener('click', () => loadPage('compliance'));
  $('#platform-filter').addEventListener('input', renderPlatformCatalog);
  $('#add-ap-form').addEventListener('submit', handleAddAp);
  $('#credential-form').addEventListener('submit', handleCredential);
  $('#ssh-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('#ssh-command').textContent); showToast('Command copied.'); }
    catch (_) { const range = document.createRange(); range.selectNodeContents($('#ssh-command')); const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range); showToast('Selected: press Ctrl+C to copy.'); }
  });
  $('#ssh-open').addEventListener('click', () => { const link = $('#ssh-open').dataset.link; if (link) window.location.assign(link); });
  $('#ssh-password').addEventListener('click', () => { const id = $('#ssh-password').dataset.profile; if (id) { closeDialog('ssh'); openRevealDialog(id); } });
  $('#reveal-form').addEventListener('submit', handleReveal);
  $('#reveal-dialog').addEventListener('close', clearReveal);
  $('#reveal-copy').addEventListener('click', copyRevealed);
  $('#trust-form').addEventListener('submit', handleTrust);
  $('#wireless-form').addEventListener('submit', handleWirelessProfile);
  $('#deployment-form').addEventListener('submit', handleDeploymentSubmit);
  $('#password-form').addEventListener('submit', handlePasswordChange);
  wireSites();
  wireNetservices();
  SettingsEditor.wire();
  Clusters.wire();
  Firmware.wire();
  Radius.wire();
  wireHelp();
  $('#backup-policy-form').addEventListener('submit', handleBackupPolicySubmit);
  $('#configure-export-button').addEventListener('click', openExportDialog);
  $('#export-form').addEventListener('submit', handleExportSubmit);
  $('#export-kind').addEventListener('change', updateExportFields);
  $('#export-auth').addEventListener('change', updateExportFields);
  $('#export-fetch-hostkey').addEventListener('click', fetchExportHostKey);
  $('#export-test').addEventListener('click', handleExportTest);
  $('#export-remove').addEventListener('click', handleExportRemove);
  ['#export-host', '#export-port'].forEach((selector) => $(selector).addEventListener('input', () => showExportHostKey(null, { needsTrust: false })));
  $('#wireless-security').addEventListener('change', updateWirelessConditionalFields);
  $('#wireless-dot11r').addEventListener('change', updateWirelessConditionalFields);
  $('#preview-deployment-button').addEventListener('click', previewDeployment);
  $('#select-online-aps').addEventListener('click', () => {
    $$('#deployment-targets input[type="checkbox"]').forEach((checkbox) => {
      const ap = findAp(checkbox.value);
      checkbox.checked = ap?.status === 'online' && Boolean(ap?.write_eligible);
    });
    updateCanaryOptions();
    invalidateDeploymentPreview();
  });
  $('#deployment-targets').addEventListener('change', () => {
    updateCanaryOptions();
    invalidateDeploymentPreview();
  });
  ['deployment-profile', 'deployment-operation', 'deployment-canary', 'deployment-batch-size', 'deployment-auto-rollback'].forEach((id) => {
    $(`#${id}`).addEventListener('change', invalidateDeploymentPreview);
  });
  $('#deployment-rollback-button').addEventListener('click', (event) => queueRollback(event.currentTarget.dataset.id));
  [
    '#ap-table-body',
    '#credential-table-body',
    '#backup-table-body',
    '#backup-status-body',
    '#diag-table-body',
    '#diag-bundle-body',
    '#bundle-command-body',
    '#wireless-table-body',
    '#deployment-table-body',
    '#deployment-target-table-body',
  ].forEach((selector) => $(selector).addEventListener('click', handleTableAction));
  $$('[data-close]').forEach((button) => button.addEventListener('click', () => closeDialog(button.dataset.close)));
}

wireEvents();
restoreSession();
