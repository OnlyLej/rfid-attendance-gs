/*
 * ========================================================
 * GOOGLE APPS SCRIPT - SECURE RFID ATTENDANCE BACKEND
 * ========================================================
 *
 * TIMEZONE: All timestamps stored and compared in Asia/Manila (UTC+8).
 * The script timezone MUST be set to Asia/Manila in project settings.
 *
 * SETUP:
 * 1. In Apps Script editor → Project Settings → Time zone → Asia/Manila
 * 2. Update spreadsheet IDs below
 * 3. Edit ADMIN_PASSWORD in setupAdminPassword(), then run it once
 * 4. Run setupDeviceApiKey() to generate device API key
 * 5. Run createSessionsSheet() to create Sessions sheet
 * 6. (Optional) Set up hourly trigger for cleanupSecurityKeys()
 * 7. Deploy as Web App (Execute as: Me, Access: Anyone)
 *
 * TECH ADMIN PANEL: Visit the root /exec URL directly (settings, portal admins)
 * Admin credentials are stored in Script Properties — never in any sheet.
 *
 * SECURITY FEATURES:
 * - Rate limiting on every endpoint (per-action sliding window)
 * - Brute-force lockout: 5 failures → 15-min lockout per username
 * - Salted SHA-256 password hashing
 * - Input validation & sanitization on all user-supplied data
 * - Admin session expiry (2h) with server-side token storage
 * - App session expiry (30min) stored in Sheets
 * - Client-side idle timeout (15min) with 60s warning countdown
 * - All error messages are generic (no info leakage)
 * - Auth verified BEFORE rate limit recorded (no key leakage in properties)
 *
 * MULTI-STUDENT PARENT SUPPORT:
 * - Parents can now be linked to multiple students
 * - studentIds column stores a JSON array (e.g. ["2024-001","2024-002"])
 * - Legacy single-studentId rows are automatically migrated on read
 */

// ========================================================
// CONFIGURATION — UPDATE THESE IDs
// ========================================================

const STUDENTS_SHEET_ID   = 'change';
const LOGS_SHEET_ID       = 'change';
const USERS_SHEET_ID      = 'change';
const SESSIONS_SHEET_ID   = 'change';

const STUDENTS_SHEET_NAME = 'Students';
const LOGS_SHEET_NAME     = 'Logs';
const USERS_SHEET_NAME    = 'Users';
const SESSIONS_SHEET_NAME = 'Sessions';

const PH_TIMEZONE           = 'Asia/Manila';
const SESSION_TIMEOUT       = 30 * 60 * 1000;      // 30 min
const ADMIN_SESSION_TIMEOUT = 2  * 60 * 60 * 1000; // 2 hours

// ========================================================
// SECURITY CONFIGURATION
// ========================================================

const MAX_LOGIN_ATTEMPTS  = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000;  // 15 min lockout
const ATTEMPT_WINDOW_MS   = 10 * 60 * 1000;  // rolling 10-min window for attempts

// Rate limit buckets: { max requests per window ms }
const RATE_LIMITS = {
  login      : { max: 10,  window: 60 * 1000 },
  adminLogin : { max: 5,   window: 60 * 1000 },
  device     : { max: 120, window: 60 * 1000 },
  read       : { max: 60,  window: 60 * 1000 },
  write      : { max: 30,  window: 60 * 1000 },
  manual     : { max: 120, window: 60 * 1000 },
  default    : { max: 30,  window: 60 * 1000 }
};

const PW_SALT = 'rfid_ph_attendance_2026_secure';

// ========================================================
// RATE LIMITING
// ========================================================

function checkRateLimit_(identifier, bucket) {
  const limit = RATE_LIMITS[bucket] || RATE_LIMITS['default'];
  const key   = 'RL_' + bucket + '_' + sanitizeKey_(identifier);
  const cache = CacheService.getScriptCache();
  const now   = Date.now();

  let record;
  try { record = JSON.parse(cache.get(key) || 'null') || { hits: [] }; }
  catch(_) { record = { hits: [] }; }

  record.hits = record.hits.filter(t => now - t < limit.window);
  if (record.hits.length >= limit.max) {
    cache.put(key, JSON.stringify(record), Math.ceil(limit.window / 1000));
    return { allowed: false, remaining: 0, retryAfterSec: Math.ceil(limit.window / 1000) };
  }
  record.hits.push(now);
  cache.put(key, JSON.stringify(record), Math.ceil(limit.window / 1000));
  return { allowed: true, remaining: limit.max - record.hits.length };
}

// ========================================================
// BRUTE-FORCE LOCKOUT
// ========================================================

function checkBruteForce_(identifier) {
  const key   = 'BF_' + sanitizeKey_(identifier);
  const now   = Date.now();
  const props = PropertiesService.getScriptProperties();
  let record;
  try { record = JSON.parse(props.getProperty(key) || 'null') || { attempts: [], lockedUntil: 0 }; }
  catch(_) { record = { attempts: [], lockedUntil: 0 }; }
  if (record.lockedUntil && now < record.lockedUntil) {
    const mins = Math.ceil((record.lockedUntil - now) / 60000);
    return { locked: true, retryAfterMin: mins };
  }
  record.attempts = (record.attempts || []).filter(t => now - t < ATTEMPT_WINDOW_MS);
  return { locked: false, record, key, props };
}

function recordFailedAttempt_(bf) {
  if (!bf.props) return;
  bf.record.attempts.push(Date.now());
  if (bf.record.attempts.length >= MAX_LOGIN_ATTEMPTS) {
    bf.record.lockedUntil = Date.now() + LOCKOUT_DURATION_MS;
    Logger.log('🔒 Locked: ' + bf.key);
  }
  bf.props.setProperty(bf.key, JSON.stringify(bf.record));
}

function clearBruteForce_(identifier) {
  PropertiesService.getScriptProperties().deleteProperty('BF_' + sanitizeKey_(identifier));
}

// ========================================================
// INPUT HELPERS
// ========================================================

function sanitizeKey_(s) {
  return String(s).replace(/[^a-zA-Z0-9_\-.@]/g, '_').substring(0, 80);
}

function sanitizeString_(s, max) {
  if (typeof s !== 'string') return '';
  return s.trim().replace(/<[^>]*>/g, '').substring(0, max || 256);
}

function validateUsername_(u) {
  return typeof u === 'string' && u.length >= 2 && u.length <= 64 && /^[a-zA-Z0-9._@\-]+$/.test(u);
}

function validatePassword_(p) {
  return typeof p === 'string' && p.length >= 8 && p.length <= 256;
}

// ========================================================
// MULTI-STUDENT ID HELPERS
// ========================================================

function parseStudentIds_(raw) {
  if (!raw && raw !== 0) return [];
  const s = raw.toString().trim();
  if (!s) return [];
  if (s.startsWith('[')) {
    try {
      const arr = JSON.parse(s);
      return Array.isArray(arr) ? arr.map(x => x.toString().trim()).filter(Boolean) : [];
    } catch(_) {}
  }
  return [s];
}

function serializeStudentIds_(arr) {
  if (!arr || !arr.length) return '';
  return JSON.stringify(arr);
}

// ========================================================
// PASSWORD HASHING
// ========================================================

function hashPassword_(password, username) {
  const salted = PW_SALT + ':' + (username || '') + ':' + password;
  const raw    = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, salted, Utilities.Charset.UTF_8);
  let hash = '';
  for (let i = 0; i < raw.length; i++) {
    let b = raw[i]; if (b < 0) b += 256;
    const s = b.toString(16); hash += s.length === 1 ? '0' + s : s;
  }
  return hash;
}

// ========================================================
// CLEANUP
// ========================================================

function cleanupSecurityKeys() {
  ownerOnly_();
  const props = PropertiesService.getScriptProperties().getProperties();
  const now   = Date.now();
  const toDelete = [];
  for (const key in props) {
    if (!key.startsWith('RL_') && !key.startsWith('BF_')) continue;
    try {
      const rec     = JSON.parse(props[key]);
      const times   = (rec.hits || []).concat(rec.attempts || []);
      const lastHit = times.length ? Math.max(...times) : 0;
      if (now - lastHit > 2 * 60 * 60 * 1000) toDelete.push(key);
    } catch(_) { toDelete.push(key); }
  }
  toDelete.forEach(k => PropertiesService.getScriptProperties().deleteProperty(k));
  Logger.log('🧹 Cleaned ' + toDelete.length + ' stale security keys');
}

// Run this once manually to wipe ALL RL_ and BF_ entries immediately
function clearAllRLKeys() {
  ownerOnly_();
  const props = PropertiesService.getScriptProperties().getProperties();
  const toDelete = Object.keys(props).filter(k => k.startsWith('RL_') || k.startsWith('BF_'));
  toDelete.forEach(k => PropertiesService.getScriptProperties().deleteProperty(k));
  Logger.log('🧹 Force-deleted ' + toDelete.length + ' RL/BF keys');
}

// ========================================================
// ADMIN SETUP
// ========================================================

function setupAdminPassword() {
  ownerOnly_();
  const ADMIN_USERNAME = 'lejel';
  const ADMIN_PASSWORD = 'CHANGE_ME'; // type a NEW password, run once, then put CHANGE_ME back

  if (ADMIN_PASSWORD === 'CHANGE_ME') { Logger.log('Admin password unchanged (placeholder).'); return; }
  if (!validatePassword_(ADMIN_PASSWORD)) {
    Logger.log('❌ Password must be at least 8 characters'); return;
  }
  const hashed = hashPassword_(ADMIN_PASSWORD, ADMIN_USERNAME);
  PropertiesService.getScriptProperties().setProperty('ADMIN_USERNAME', ADMIN_USERNAME);
  PropertiesService.getScriptProperties().setProperty('ADMIN_PASSWORD_HASH', hashed);
  Logger.log('✅ Admin credentials saved.');
  Logger.log('   Username : ' + ADMIN_USERNAME);
  Logger.log('   Hash     : ' + hashed);
}

function setupDeviceApiKey() {
  ownerOnly_();
  const apiKey = Utilities.getUuid();
  PropertiesService.getScriptProperties().setProperty('DEVICE_API_KEY', apiKey);
  Logger.log('=== Device API Key: ' + apiKey + ' ===');
}

function createSessionsSheet() {
  ownerOnly_();
  try {
    const ss = SpreadsheetApp.openById(SESSIONS_SHEET_ID);
    let sheet = ss.getSheetByName(SESSIONS_SHEET_NAME);
    if (!sheet) sheet = ss.insertSheet(SESSIONS_SHEET_NAME);
    const data = sheet.getDataRange().getValues();
    if (!data.length || data[0][0] !== 'SessionToken') {
      sheet.clear();
      sheet.appendRow(['SessionToken','Username','UserType','ExpiresAt','FullName','StudentIds','AssignedClasses']);
      const h = sheet.getRange(1,1,1,7);
      h.setFontWeight('bold'); h.setBackground('#4285f4'); h.setFontColor('#ffffff');
      sheet.setFrozenRows(1);
    }
    Logger.log('✅ Sessions sheet ready.');
  } catch(e) { logError_('createSessionsSheet', e); }
}

function initialSetup() {
  ownerOnly_();
  setupAdminPassword();
  setupDeviceApiKey();
  createSessionsSheet();
  Logger.log('✅ Done! Set project timezone to Asia/Manila in Project Settings.');
}

// ========================================================
// TIMEZONE HELPERS
// ========================================================

function getPhTodayMidnight_() {
  const phDateStr = Utilities.formatDate(new Date(), PH_TIMEZONE, 'yyyy-MM-dd');
  return new Date(phDateStr + 'T00:00:00+08:00');
}

function getPhTomorrowMidnight_() {
  return new Date(getPhTodayMidnight_().getTime() + 24 * 60 * 60 * 1000);
}

function utcSecondsToDate_(unixSeconds) {
  return new Date(unixSeconds * 1000);
}

// ========================================================
// ROUTER — doGet
// ========================================================

function doGet(e) {
  try {
    const params = e.parameter;
    const action = params.action;

    if (!action || params.page === 'users') return serveAdminPanel_();

    if (action === 'getPublicLiveStats') {
      const rl = checkRateLimit_('public', 'read');
      if (!rl.allowed) return createResponse_(false, 'Rate limit exceeded.');
      return getPublicLiveStats_();
    }

    if (action === 'authenticateUser') {
      const rl = checkRateLimit_(params.username || 'anon', 'login');
      if (!rl.allowed) return createResponse_(false, 'Too many requests. Try again in ' + rl.retryAfterSec + 's.');
      return authenticateUser_(params.username, params.password);
    }

    // ── DEVICE ENDPOINTS: auth first, then rate limit ──
    if (action === 'getStudentWhitelist' || action === 'getLatestStatuses') {
      if (!verifyDeviceApiKey_(params.apiKey)) return createResponse_(false, 'Unauthorized device');
      const rl = checkRateLimit_(params.apiKey, 'device');
      if (!rl.allowed) return createResponse_(false, 'Rate limit exceeded.');
      if (action === 'getStudentWhitelist') return getStudentWhitelist_();
      return getLatestStatuses_();
    }

    const rl = checkRateLimit_(params.sessionToken || 'anon', 'read');
    if (!rl.allowed) return createResponse_(false, 'Rate limit exceeded.');
    const session = verifySession_(params.sessionToken);
    if (!session) return createResponse_(false, 'Session expired or invalid');

    switch (action) {
      case 'getStudents':       return getStudents_(session);
      case 'getLogs':           return getLogs_(session, params);
      case 'getClasses':        return getClasses_(session);
      case 'getDashboardStats': return getDashboardStats_(session, params);
      case 'getLiveCounts':     return getLiveCounts_(session);
      case 'getParentLinks':    return getParentLinks_(session);
      case 'portalGetUsers':    return portalGetUsers_(session);
      case 'portalRoster':      return portalRoster_(session);
      default:                  return createResponse_(false, 'Invalid action');
    }
  } catch(error) {
    logError_('doGet', error);
    return createResponse_(false, 'Server error');
  }
}

// ========================================================
// ROUTER — doPost
// ========================================================

function doPost(e) {
  try {
    const data = JSON.parse(e.postData.contents);

    // ── DEVICE ENDPOINTS: auth first, then rate limit ──
    if (data.action === 'markAttendance' || data.action === 'batchMarkAttendance') {
      if (!verifyDeviceApiKey_(data.apiKey)) return createResponse_(false, 'Unauthorized device');
      const rl = checkRateLimit_(data.apiKey, 'device');
      if (!rl.allowed) return createResponse_(false, 'Rate limit exceeded.');
      if (data.action === 'markAttendance')      return markAttendance_(data.cardUID);
      if (data.action === 'batchMarkAttendance') return batchMarkAttendance_(data.logs, data.deviceId || '');
    }

    // ── MESSENGER BOT (called only by the Cloudflare Worker) ──
    if (['botRegister','botStatus','botUnsubscribe','botCancel','botEditStart','botDisconnect','botGetLang','botSetLang','botConsent','botIdle','botHealth'].includes(data.action)) {
      if (!verifyBotSecret_(data.secret)) return createResponse_(false, 'Unauthorized');
      if (data.action === 'botRegister') return botRegister_(data.psid, data.studentId);
      if (data.action === 'botStatus')   return botStatus_(data.psid);
      if (data.action === 'botDisconnect') return botDisconnect_(data.psid, data.studentId);
      if (data.action === 'botGetLang')  return botGetLang_(data.psid);
      if (data.action === 'botSetLang')  return botSetLang_(data.psid, data.lang);
      if (data.action === 'botIdle')     return botIdle_(data.psid);
      if (data.action === 'botHealth')   return botHealth_(data.workerUrl);
      if (data.action === 'botConsent')  return botConsent_(data.psid);
      if (data.action === 'botCancel')   return botCancel_(data.psid, data.studentId);
      if (data.action === 'botEditStart') return botEditStart_(data.psid, data.studentId);
      return botUnsubscribe_(data.psid);
    }

    // ── PARENT ALERT APPROVAL (portal: admin and teachers) ──
    if (data.action === 'reviewParentLink') {
      const rl = checkRateLimit_(data.sessionToken || 'anon', 'write');
      if (!rl.allowed) return createResponse_(false, 'Rate limit exceeded.');
      const session = verifySession_(data.sessionToken);
      if (!session) return createResponse_(false, 'Session expired or invalid');
      return reviewParentLink_(session, data.code, data.row, data.decision);
    }

    // ── STUDENTS (admins, and teachers for their advisory classes) ──
    if (data.action === 'portalSaveStudent') {
      if (!checkRateLimit_(data.sessionToken || 'anon', 'write').allowed) return createResponse_(false, 'Rate limit exceeded.');
      const session = verifySession_(data.sessionToken);
      if (!session) return createResponse_(false, 'Session expired or invalid');
      return portalSaveStudent_(session, data.student, data.isNew);
    }

    // ── USER MANAGEMENT (portal admins only) ──
    if (['portalSaveUser','portalDeleteUser','portalDeleteData'].includes(data.action)) {
      if (!checkRateLimit_(data.sessionToken || 'anon', 'write').allowed) return createResponse_(false, 'Rate limit exceeded.');
      const session = verifySession_(data.sessionToken);
      if (!session) return createResponse_(false, 'Session expired or invalid');
      if (session.userType !== 'admin') return createResponse_(false, 'Not allowed');
      if (data.action === 'portalDeleteData') return portalDeleteData_(session, data.type, data.id);
      return data.action === 'portalSaveUser' ? portalSaveUser_(data.user, data.isNew) : portalDeleteUser_(data.username);
    }

    // ── MANUAL ATTENDANCE (portal admins only) ──
    if (data.action === 'portalMarkAttendance') {
      if (!checkRateLimit_(data.sessionToken || 'anon', 'manual').allowed) return createResponse_(false, 'Too many saves. Wait a minute and try again.');
      const session = verifySession_(data.sessionToken);
      if (!session) return createResponse_(false, 'Session expired or invalid');
      return portalMarkAttendance_(session, data);
    }

    if (data.action === 'logout') {
      if (data.sessionToken) deleteSession_(data.sessionToken);
      return createResponse_(true, 'Logged out');
    }

    return createResponse_(false, 'Invalid action');
  } catch(error) {
    logError_('doPost', error);
    return createResponse_(false, 'Server error');
  }
}

// ========================================================
// TECH ADMIN PANEL (root /exec URL): settings and portal admin accounts
// Teachers and parents are managed in the portal (Users page).
// SECURITY: a served HTML page can call ANY function whose name does not end
// in "_" through google.script.run. Keep every new internal function ending in "_".
// ========================================================

function tech(op, token, data) {
  data = data || {};
  const unwrap = r => JSON.parse(r.getContent());
  if (op === 'login') {
    if (!checkRateLimit_(data.username || 'anon', 'adminLogin').allowed) return { success: false, message: 'Too many requests. Wait a minute.' };
    return unwrap(adminAuthenticateUser_(data.username, data.password));
  }
  if (!verifyAdminSession_(token)) return { success: false, message: 'Session expired. Sign in again.' };
  const props = PropertiesService.getScriptProperties();

  if (op === 'get') {
    return {
      success: true,
      settings: {
        ALERTS_ENABLED: props.getProperty('ALERTS_ENABLED') !== 'false',
        MAX_PENDING: botLimit_('MAX_PENDING', DEFAULT_MAX_PENDING),
        MAX_APPROVED: botLimit_('MAX_APPROVED', DEFAULT_MAX_APPROVED),
        WORKER_URL: props.getProperty('WORKER_URL') || '',
        hasSecret: !!props.getProperty('BOT_SECRET')
      },
      admins: unwrap(adminGetUsers_()).users.filter(u => u.userType === 'admin')
        .map(u => ({ username: String(u.username), fullName: String(u.fullName) }))
    };
  }
  if (op === 'saveSettings') {
    const limit = v => Math.min(20, Math.max(1, parseInt(v, 10) || 1));
    const url = String(data.WORKER_URL || '').trim();
    if (url && !/^https:\/\/\S+$/.test(url)) return { success: false, message: 'Worker URL must start with https://' };
    props.setProperty('ALERTS_ENABLED', data.ALERTS_ENABLED ? 'true' : 'false');
    props.setProperty('MAX_PENDING', String(limit(data.MAX_PENDING)));
    props.setProperty('MAX_APPROVED', String(limit(data.MAX_APPROVED)));
    props.setProperty('WORKER_URL', url);
    if (data.BOT_SECRET) props.setProperty('BOT_SECRET', String(data.BOT_SECRET).trim());
    return { success: true, message: 'Settings saved' };
  }
  if (op === 'saveAdmin') { // creates a portal admin, or resets an existing admin's password
    const users = unwrap(adminGetUsers_()).users;
    const existing = users.find(u => u.username === data.username);
    if (existing && existing.userType !== 'admin') return { success: false, message: 'That username belongs to a non-admin account' };
    if (!validatePassword_(data.password)) return { success: false, message: 'Password must be at least 8 characters' };
    const user = { username: String(data.username || ''), password: data.password, userType: 'admin',
      fullName: data.fullName || (existing && existing.fullName) || data.username, studentIds: [], assignedClasses: [] };
    const out = unwrap(existing ? adminUpdateUser_(user) : adminCreateUser_(user));
    if (out.success) deleteSessionsFor_(user.username);
    return out;
  }
  if (op === 'deleteAdmin') {
    const target = unwrap(adminGetUsers_()).users.find(u => u.username === data.username);
    if (!target || target.userType !== 'admin') return { success: false, message: 'Admin not found' };
    deleteSessionsFor_(data.username);
    return unwrap(adminDeleteUser_(data.username));
  }
  if (op === 'unlock') {
    Object.keys(props.getProperties()).filter(k => k.indexOf('BF_') === 0).forEach(k => props.deleteProperty(k));
    return { success: true, message: 'Login lockouts cleared' };
  }
  return { success: false, message: 'Unknown action' };
}

function serveAdminPanel_() {
  const html = `<!DOCTYPE html>
<html><head><meta charset="UTF-8"/>
<style>
  body{font-family:system-ui,sans-serif;background:#0a0c10;color:#e8eaf0;max-width:420px;margin:0 auto;padding:20px}
  section{background:#12151c;border:1px solid #252a38;border-radius:12px;padding:16px;margin-bottom:14px}
  h1{font-size:18px}h2{font-size:14px;margin-top:0}
  label{display:block;font-size:12px;color:#9ca3af;margin:8px 0 4px}
  input{box-sizing:border-box;width:100%;padding:9px;border-radius:8px;border:1px solid #252a38;background:#1a1e28;color:#e8eaf0}
  input[type=checkbox]{width:auto}
  button{margin-top:10px;padding:9px 14px;border:0;border-radius:8px;background:#4f8ef7;color:#fff;font-weight:600;cursor:pointer}
  li{margin:6px 0;font-size:13px}li button{margin:0 0 0 8px;padding:3px 8px;background:#f74f6a}
  #msg{color:#f79c4f;font-size:13px;min-height:18px}#main{display:none}
</style></head><body>
<h1>RFID Attendance · Tech Admin</h1>
<p id="msg"></p>
<section id="login">
  <label>Username</label><input id="user" autocapitalize="off"/>
  <label>Password</label><input id="pass" type="password"/>
  <button onclick="login()">Sign in</button>
</section>
<div id="main">
  <section><h2>Messenger alerts</h2>
    <label><input type="checkbox" id="ALERTS_ENABLED"/> Alerts enabled</label>
    <label>Max pending requests per parent</label><input id="MAX_PENDING" type="number" min="1" max="20"/>
    <label>Max approved children per parent</label><input id="MAX_APPROVED" type="number" min="1" max="20"/>
    <label>Worker URL</label><input id="WORKER_URL"/>
    <label>Bot secret (leave blank to keep)</label><input id="BOT_SECRET" type="password"/>
    <button onclick="save()">Save settings</button>
  </section>
  <section><h2>Portal admins</h2><ul id="admins"></ul>
    <label>Username</label><input id="aUser" autocapitalize="off"/>
    <label>Full name</label><input id="aName"/>
    <label>Password (min 8)</label><input id="aPass" type="password"/>
    <button onclick="saveAdmin()">Create or reset password</button>
  </section>
  <section><h2>Maintenance</h2><button onclick="run('unlock',{},load)">Clear login lockouts</button></section>
</div>
<script>
let token = '';
const $ = id => document.getElementById(id);
function run(op, data, done) {
  $('msg').textContent = 'Working…';
  google.script.run
    .withFailureHandler(() => { $('msg').textContent = 'Server error'; })
    .withSuccessHandler(out => { $('msg').textContent = out.message || ''; if (out.success && done) done(out); })
    .tech(op, token, data);
}
function login() {
  run('login', { username: $('user').value.trim(), password: $('pass').value }, out => {
    token = out.adminToken; $('login').style.display = 'none'; $('main').style.display = 'block'; load();
  });
}
function load() {
  run('get', {}, out => {
    const s = out.settings;
    $('ALERTS_ENABLED').checked = s.ALERTS_ENABLED;
    ['MAX_PENDING','MAX_APPROVED','WORKER_URL'].forEach(k => { $(k).value = s[k]; });
    $('BOT_SECRET').placeholder = s.hasSecret ? 'set' : 'not set';
    $('admins').textContent = '';
    out.admins.forEach(a => {
      const li = document.createElement('li'), b = document.createElement('button');
      li.textContent = a.username + ' (' + a.fullName + ')';
      b.textContent = 'Delete';
      b.onclick = () => { if (confirm('Delete admin ' + a.username + '?')) run('deleteAdmin', { username: a.username }, load); };
      li.appendChild(b); $('admins').appendChild(li);
    });
  });
}
function save() {
  run('saveSettings', {
    ALERTS_ENABLED: $('ALERTS_ENABLED').checked, MAX_PENDING: $('MAX_PENDING').value,
    MAX_APPROVED: $('MAX_APPROVED').value, WORKER_URL: $('WORKER_URL').value, BOT_SECRET: $('BOT_SECRET').value
  }, () => { $('BOT_SECRET').value = ''; });
}
function saveAdmin() {
  run('saveAdmin', { username: $('aUser').value.trim(), fullName: $('aName').value.trim(), password: $('aPass').value },
    () => { $('aPass').value = ''; load(); });
}
</script></body></html>`;
  return HtmlService.createHtmlOutput(html).setTitle('Tech Admin · RFID Attendance')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1');
}

// ========================================================
// ADMIN AUTHENTICATION
// ========================================================

function adminAuthenticateUser_(username, password) {
  try {
    if (!validateUsername_(username) || !validatePassword_(password)) {
      return createResponse_(false, 'Invalid credentials');
    }
    const bf = checkBruteForce_('admin_' + username);
    if (bf.locked) return createResponse_(false, 'Account locked. Try again in ' + bf.retryAfterMin + ' minute(s).');
    const storedUsername = PropertiesService.getScriptProperties().getProperty('ADMIN_USERNAME');
    const storedHash     = PropertiesService.getScriptProperties().getProperty('ADMIN_PASSWORD_HASH');
    if (!storedUsername || !storedHash) return createResponse_(false, 'Admin not configured. Run setupAdminPassword() first.');
    const providedHash = hashPassword_(password, username);
    let match = (username === storedUsername);
    let hashMatch = true;
    for (let i = 0; i < storedHash.length; i++) {
      if (providedHash[i] !== storedHash[i]) hashMatch = false;
    }
    match = match && hashMatch && providedHash.length === storedHash.length;
    if (!match) {
      recordFailedAttempt_(bf); logActivity_('AdminLogin', username, 'Failed');
      return createResponse_(false, 'Invalid credentials');
    }
    clearBruteForce_('admin_' + username);
    const token   = Utilities.getUuid();
    const expires = Date.now() + ADMIN_SESSION_TIMEOUT;
    PropertiesService.getScriptProperties().setProperty('ADMIN_TOKEN', token);
    PropertiesService.getScriptProperties().setProperty('ADMIN_TOKEN_EXPIRES', expires.toString());
    logActivity_('AdminLogin', username, 'Success');
    return createResponse_(true, 'Authenticated', { adminToken: token });
  } catch(error) { logError_('adminAuthenticateUser', error); return createResponse_(false, 'Authentication error'); }
}

function verifyAdminSession_(token) {
  if (!token) return null;
  try {
    const storedToken   = PropertiesService.getScriptProperties().getProperty('ADMIN_TOKEN');
    const storedExpires = PropertiesService.getScriptProperties().getProperty('ADMIN_TOKEN_EXPIRES');
    if (!storedToken || token !== storedToken) return null;
    if (Date.now() > parseInt(storedExpires || '0', 10)) return null;
    return { token };
  } catch(error) { logError_('verifyAdminSession', error); return null; }
}

// ========================================================
// ADMIN USER CRUD
// ========================================================

function adminGetStudents_() {
  try {
    const ss    = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const sheet = ss.getSheetByName(STUDENTS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const students = [];
    for (let i = 1; i < data.length; i++) {
      if (!data[i][0] || !data[i][1] || !data[i][2] || !data[i][3]) continue;
      students.push({ studentId: data[i][1].toString(), name: data[i][2].toString(), class: data[i][3].toString() });
    }
    return createResponse_(true, 'Students retrieved', { students });
  } catch(error) { logError_('adminGetStudents', error); return createResponse_(false, 'Error retrieving students'); }
}

function adminGetUsers_() {
  try {
    const ss    = SpreadsheetApp.openById(USERS_SHEET_ID);
    const sheet = ss.getSheetByName(USERS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const users = [];
    for (let i = 1; i < data.length; i++) {
      if (!data[i][0]) continue;
      users.push({
        username:        data[i][0],
        userType:        data[i][2],
        fullName:        data[i][3],
        studentIds:      parseStudentIds_(data[i][4]),
        assignedClasses: data[i][5] ? JSON.parse(data[i][5]) : [],
        advisoryClasses: data[i][6] ? JSON.parse(data[i][6]) : []
      });
    }
    return createResponse_(true, 'Users retrieved', { users });
  } catch(error) { logError_('adminGetUsers', error); return createResponse_(false, 'Error retrieving users'); }
}

function adminGetAvailableClasses_() {
  try {
    const ss    = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const sheet = ss.getSheetByName(STUDENTS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const set   = new Set();
    for (let i = 1; i < data.length; i++) {
      if (data[i][3]) set.add(data[i][3].toString().trim());
    }
    return createResponse_(true, 'Classes retrieved', { classes: Array.from(set).sort() });
  } catch(error) { logError_('adminGetAvailableClasses', error); return createResponse_(false, 'Error retrieving classes'); }
}

function adminCreateUser_(user) {
  try {
    if (!user || !validateUsername_(user.username) || !validatePassword_(user.password) || !user.fullName || !user.userType) {
      return createResponse_(false, 'Missing or invalid fields (username min 2 chars, password min 8 chars)');
    }
    const fullName = sanitizeString_(user.fullName, 128);
    const userType = ['teacher','parent','admin'].includes(user.userType) ? user.userType : null;
    if (!userType) return createResponse_(false, 'Invalid user type');
    const ss    = SpreadsheetApp.openById(USERS_SHEET_ID);
    const sheet = ss.getSheetByName(USERS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = 1; i < data.length; i++) {
      if (data[i][0] === user.username) return createResponse_(false, 'Username already exists');
    }
    const studentIds = (Array.isArray(user.studentIds) ? user.studentIds : [])
      .map(id => sanitizeString_(id.toString(), 64)).filter(Boolean);
    sheet.appendRow([
      user.username, hashPassword_(user.password, user.username), userType, fullName,
      serializeStudentIds_(studentIds),
      (user.assignedClasses && user.assignedClasses.length) ? JSON.stringify(user.assignedClasses) : '',
      (user.advisoryClasses && user.advisoryClasses.length) ? JSON.stringify(user.advisoryClasses) : ''
    ]);
    logActivity_('AdminCreateUser', user.username, userType);
    return createResponse_(true, 'User created');
  } catch(error) { logError_('adminCreateUser', error); return createResponse_(false, 'Error creating user'); }
}

function adminUpdateUser_(user) {
  try {
    if (!user || !user.username) return createResponse_(false, 'Username required');
    if (user.password && !validatePassword_(user.password)) return createResponse_(false, 'Password must be at least 8 characters');
    const ss    = SpreadsheetApp.openById(USERS_SHEET_ID);
    const sheet = ss.getSheetByName(USERS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = 1; i < data.length; i++) {
      if (data[i][0] === user.username) {
        const row = i + 1;
        if (user.password) sheet.getRange(row, 2).setValue(hashPassword_(user.password, user.username));
        if (user.userType && ['teacher','parent','admin'].includes(user.userType)) sheet.getRange(row, 3).setValue(user.userType);
        if (user.fullName) sheet.getRange(row, 4).setValue(sanitizeString_(user.fullName, 128));
        const studentIds = (Array.isArray(user.studentIds) ? user.studentIds : [])
          .map(id => sanitizeString_(id.toString(), 64)).filter(Boolean);
        sheet.getRange(row, 5).setValue(serializeStudentIds_(studentIds));
        sheet.getRange(row, 6).setValue((user.assignedClasses && user.assignedClasses.length) ? JSON.stringify(user.assignedClasses) : '');
        // Only the portal sends this, so other callers leave the column as it is
        if (Array.isArray(user.advisoryClasses)) sheet.getRange(row, 7).setValue(user.advisoryClasses.length ? JSON.stringify(user.advisoryClasses) : '');
        logActivity_('AdminUpdateUser', user.username, 'updated');
        return createResponse_(true, 'User updated');
      }
    }
    return createResponse_(false, 'User not found');
  } catch(error) { logError_('adminUpdateUser', error); return createResponse_(false, 'Error updating user'); }
}

function adminDeleteUser_(username) {
  try {
    if (!username) return createResponse_(false, 'Username required');
    const ss    = SpreadsheetApp.openById(USERS_SHEET_ID);
    const sheet = ss.getSheetByName(USERS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = data.length - 1; i >= 1; i--) {
      if (data[i][0] === username) {
        sheet.deleteRow(i + 1);
        logActivity_('AdminDeleteUser', username, 'deleted');
        return createResponse_(true, 'User deleted');
      }
    }
    return createResponse_(false, 'User not found');
  } catch(error) { logError_('adminDeleteUser', error); return createResponse_(false, 'Error deleting user'); }
}

// public live stats
function getPublicLiveStats_() {
  try {
    const cache  = CacheService.getScriptCache();
    const cached = cache.get('PUBLIC_LIVE_STATS');
    if (cached) return createResponse_(true, 'Live stats', JSON.parse(cached));

    const lData = SpreadsheetApp.openById(LOGS_SHEET_ID).getSheetByName(LOGS_SHEET_NAME).getDataRange().getValues();
    const today = getPhTodayMidnight_(), tmr = getPhTomorrowMidnight_();
    let logsToday = 0;
    for (let i = lData.length - 1; i >= 1; i--) {
      const d = new Date(lData[i][0]);
      if (d < today) break; // sheet is chronological — stop once we pass today
      if (d < tmr) logsToday++;
    }

    const data = { logsToday };
    cache.put('PUBLIC_LIVE_STATS', JSON.stringify(data), 30);
    return createResponse_(true, 'Live stats', data);
  } catch(error) { logError_('getPublicLiveStats', error); return createResponse_(false, 'Error'); }
}

// ========================================================
// GET LATEST STATUSES
// ========================================================

function getLatestStatuses_() {
  try {
    const ss_logs       = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const logsSheet     = ss_logs.getSheetByName(LOGS_SHEET_NAME);
    const logsData      = logsSheet.getDataRange().getValues();
    const ss_students   = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const studentsSheet = ss_students.getSheetByName(STUDENTS_SHEET_NAME);
    const studentsData  = studentsSheet.getDataRange().getValues();
    const todayPh = getPhTodayMidnight_();
    const latestStatuses = {};
    for (let i = logsData.length - 1; i >= 1; i--) {
      const logDate   = new Date(logsData[i][0]);
      const studentId = logsData[i][2];
      const status    = logsData[i][5];
      if (logDate >= todayPh && !latestStatuses[studentId]) {
        latestStatuses[studentId] = { lastStatus: status, lastTimestamp: Math.floor(logDate.getTime()/1000) };
      }
    }
    const statuses = [];
    for (let i = 1; i < studentsData.length; i++) {
      const studentId = studentsData[i][1] ? studentsData[i][1].toString() : '';
      const info = latestStatuses[studentId];
      statuses.push({ studentId, lastStatus: info?info.lastStatus:'OUT', lastTimestamp: info?info.lastTimestamp:0 });
    }
    return createResponse_(true, 'Statuses retrieved', { statuses, count: statuses.length, timestamp: Math.floor(Date.now()/1000) });
  } catch(error) { logError_('getLatestStatuses', error); return createResponse_(false, 'Error retrieving statuses'); }
}

// ========================================================
// GET STUDENT WHITELIST
// ========================================================

function getStudentWhitelist_() {
  try {
    const ss_students   = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const studentsSheet = ss_students.getSheetByName(STUDENTS_SHEET_NAME);
    const studentsData  = studentsSheet.getDataRange().getValues();
    const ss_logs   = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const logsSheet = ss_logs.getSheetByName(LOGS_SHEET_NAME);
    const logsData  = logsSheet.getDataRange().getValues();
    const todayPh = getPhTodayMidnight_();
    const latestStatuses = {};
    for (let i = logsData.length - 1; i >= 1; i--) {
      const logDate   = new Date(logsData[i][0]);
      const studentId = logsData[i][2];
      const status    = logsData[i][5];
      if (logDate >= todayPh && !latestStatuses[studentId]) {
        latestStatuses[studentId] = { lastStatus: status, lastTimestamp: Math.floor(logDate.getTime()/1000) };
      }
    }
    const students = [];
    for (let i = 1; i < studentsData.length; i++) {
      const row = studentsData[i];
      if (!row[0] && !row[1] && !row[2] && !row[3]) continue; // skip fully blank rows
      if (!row[0] || !row[1]) continue;                        // cardUID and studentId are required
      const cardUID   = studentsData[i][0].toString().toUpperCase().trim();
      const studentId = row[1].toString();
      const info = latestStatuses[studentId] || { lastStatus: 'OUT', lastTimestamp: 0 };
      students.push({ cardUID, studentId, name: sanitizeForJson_(row[2]), class: sanitizeForJson_(row[3]), lastStatus: info.lastStatus, lastTimestamp: info.lastTimestamp });
    }
    return createResponse_(true, 'Whitelist retrieved', { students, count: students.length, timestamp: Math.floor(Date.now()/1000) });
  } catch(error) { logError_('getStudentWhitelist', error); return createResponse_(false, 'Error retrieving whitelist'); }
}

// ========================================================
// BATCH ATTENDANCE MARKING
// ========================================================

function batchMarkAttendance_(logs, deviceId) {
  try {
    if (!logs || !Array.isArray(logs) || logs.length === 0) return createResponse_(false, 'No logs provided');
    const ss    = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const sheet = ss.getSheetByName(LOGS_SHEET_NAME);
    let successCount = 0, errorCount = 0, duplicateCount = 0;
    const errors = [], updatedStatuses = {}, alerts = [];
    for (let i = 0; i < logs.length; i++) {
      try {
        const log = logs[i];
        if (!log.cardUID || !log.studentId || !log.timestamp) {
          errors.push({ index: i, error: 'Missing required fields' }); errorCount++; continue;
        }
        const timestamp = utcSecondsToDate_(log.timestamp);
        sheet.appendRow([timestamp, log.cardUID, log.studentId, log.name, log.class, log.status, deviceId]);
        successCount++;
        alerts.push({ studentId: log.studentId, name: log.name, status: log.status, unixTime: log.timestamp });
        updatedStatuses[log.studentId] = { lastStatus: log.status, lastTimestamp: log.timestamp };
        logActivity_('Batch', log.studentId, log.status + ' at ' + Utilities.formatDate(timestamp, PH_TIMEZONE, 'yyyy-MM-dd HH:mm:ss'));
      } catch(logError) { errors.push({ index: i, error: logError.toString() }); errorCount++; }
    }
    notifyParents_(alerts);
    const updatedStatusesArray = Object.entries(updatedStatuses).map(([studentId, s]) => ({
      studentId, lastStatus: s.lastStatus, lastTimestamp: s.lastTimestamp
    }));
    return createResponse_(true, 'Batch processed', {
      successCount, duplicateCount, errorCount, totalLogs: logs.length,
      updatedStatuses: updatedStatusesArray, errors: errors.length ? errors : undefined
    });
  } catch(error) { logError_('batchMarkAttendance', error); return createResponse_(false, 'Batch error'); }
}

// ========================================================
// SINGLE ATTENDANCE MARKING
// ========================================================

function markAttendance_(cardUID) {
  try {
    const student = findStudent_(cardUID);
    if (!student) { logActivity_('Card Scan', cardUID, 'Not registered'); return createResponse_(false, 'Card not registered'); }
    const status    = determineStatus_(student.studentId);
    const timestamp = new Date();
    logAttendance_(timestamp, cardUID, student.studentId, student.name, student.class, status);
    logActivity_('Attendance', student.studentId, status);
    notifyParents_([{ studentId: student.studentId, name: student.name, status, unixTime: Math.floor(timestamp.getTime()/1000) }]);
    return createResponse_(true, 'Attendance marked', {
      name: student.name, status, class: student.class, studentId: student.studentId,
      time: Utilities.formatDate(timestamp, PH_TIMEZONE, 'HH:mm:ss'),
      lastStatus: status, lastTimestamp: Math.floor(timestamp.getTime()/1000)
    });
  } catch(error) { logError_('markAttendance', error); return createResponse_(false, 'Error marking attendance'); }
}

// ========================================================
// AUTH / SESSION
// ========================================================

function verifyDeviceApiKey_(providedKey) {
  if (!providedKey) return false;
  const validKey = PropertiesService.getScriptProperties().getProperty('DEVICE_API_KEY');
  if (!validKey) { Logger.log('ERROR: DEVICE_API_KEY not set!'); return false; }
  return providedKey === validKey;
}

function verifySession_(sessionToken) {
  if (!sessionToken) return null;
  try {
    const ss    = SpreadsheetApp.openById(SESSIONS_SHEET_ID);
    const sheet = ss.getSheetByName(SESSIONS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = 1; i < data.length; i++) {
      if (data[i][0] === sessionToken) {
        const expiresAt = new Date(data[i][3]).getTime();
        if (Date.now() > expiresAt) { sheet.deleteRow(i+1); return null; }
        return {
          token:           data[i][0],
          username:        data[i][1],
          userType:        data[i][2],
          fullName:        data[i][4],
          studentIds:      parseStudentIds_(data[i][5]),
          assignedClasses: data[i][6] ? JSON.parse(data[i][6]) : []
        };
      }
    }
    return null;
  } catch(error) { logError_('verifySession', error); return null; }
}

function createSession_(username, userType, fullName, studentIds, assignedClasses) {
  try {
    const sessionToken = Utilities.getUuid();
    const expiresAt    = new Date(Date.now() + SESSION_TIMEOUT);
    const ss    = SpreadsheetApp.openById(SESSIONS_SHEET_ID);
    const sheet = ss.getSheetByName(SESSIONS_SHEET_NAME);
    cleanExpiredSessions_();
    sheet.appendRow([
      sessionToken, username, userType, expiresAt, fullName,
      serializeStudentIds_(Array.isArray(studentIds) ? studentIds : []),
      assignedClasses ? JSON.stringify(assignedClasses) : ''
    ]);
    return sessionToken;
  } catch(error) { logError_('createSession', error); return null; }
}

function cleanExpiredSessions_() {
  try {
    const ss    = SpreadsheetApp.openById(SESSIONS_SHEET_ID);
    const sheet = ss.getSheetByName(SESSIONS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const now   = Date.now();
    for (let i = data.length-1; i >= 1; i--) {
      if (now > new Date(data[i][3]).getTime()) sheet.deleteRow(i+1);
    }
  } catch(error) { logError_('cleanExpiredSessions', error); }
}

function deleteSession_(sessionToken) {
  try {
    const ss    = SpreadsheetApp.openById(SESSIONS_SHEET_ID);
    const sheet = ss.getSheetByName(SESSIONS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = data.length - 1; i >= 1; i--) {
      if (data[i][0] === sessionToken) {
        sheet.deleteRow(i + 1);
        logActivity_('Logout', data[i][1], 'Session deleted');
        return;
      }
    }
  } catch(error) { logError_('deleteSession', error); }
}

function authenticateUser_(username, password) {
  try {
    if (!validateUsername_(username) || !validatePassword_(password)) return createResponse_(false, 'Invalid credentials');
    const bf = checkBruteForce_('user_' + username);
    if (bf.locked) return createResponse_(false, 'Account locked. Try again in ' + bf.retryAfterMin + ' minute(s).');
    const ss    = SpreadsheetApp.openById(USERS_SHEET_ID);
    const sheet = ss.getSheetByName(USERS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = 1; i < data.length; i++) {
      if (data[i][0] === username) {
        if (data[i][1] === hashPassword_(password, username)) {
          clearBruteForce_('user_' + username);
          const studentIds   = parseStudentIds_(data[i][4]);
          const sessionToken = createSession_(username, data[i][2], data[i][3], studentIds, data[i][5] ? JSON.parse(data[i][5]) : []);
          if (!sessionToken) return createResponse_(false, 'Failed to create session');
          logActivity_('Login', username, 'Success');
          return createResponse_(true, 'Authentication successful', { sessionToken, userType: data[i][2], fullName: data[i][3], username, studentIds });
        }
        recordFailedAttempt_(bf); logActivity_('Login', username, 'Failed');
        return createResponse_(false, 'Invalid credentials');
      }
    }
    recordFailedAttempt_(bf); logActivity_('Login', username, 'Failed - not found');
    return createResponse_(false, 'Invalid credentials');
  } catch(error) { logError_('authenticateUser', error); return createResponse_(false, 'Authentication error'); }
}

// ========================================================
// STUDENT / LOG HELPERS
// ========================================================

function findStudent_(cardUID) {
  try {
    const ss    = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const sheet = ss.getSheetByName(STUDENTS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    for (let i = 1; i < data.length; i++) {
      if (!data[i][0] || !data[i][1] || !data[i][2] || !data[i][3]) continue;
      if (data[i][0].toString().toUpperCase() === cardUID.toUpperCase()) {
        return { cardUID: data[i][0], studentId: data[i][1], name: data[i][2], class: data[i][3] };
      }
    }
    return null;
  } catch(error) { logError_('findStudent', error); return null; }
}

function determineStatus_(studentId) {
  try {
    const ss    = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const sheet = ss.getSheetByName(LOGS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const todayPh    = getPhTodayMidnight_();
    const tomorrowPh = getPhTomorrowMidnight_();
    let lastStatus = 'OUT';
    for (let i = data.length-1; i >= 1; i--) {
      const logDate = new Date(data[i][0]);
      if (logDate >= todayPh && logDate < tomorrowPh && String(data[i][2]) === String(studentId)) {
        lastStatus = data[i][5]; break;
      }
    }
    return lastStatus === 'OUT' ? 'IN' : 'OUT';
  } catch(error) { logError_('determineStatus', error); return 'IN'; }
}

function logAttendance_(timestamp, cardUID, studentId, name, studentClass, status) {
  try {
    const ss    = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const sheet = ss.getSheetByName(LOGS_SHEET_NAME);
    sheet.appendRow([timestamp, cardUID, studentId, name, studentClass, status]);
    return true;
  } catch(error) { logError_('logAttendance', error); return false; }
}

// ========================================================
// DATA FETCH ENDPOINTS
// ========================================================

function getStudents_(session) {
  try {
    const ss    = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const sheet = ss.getSheetByName(STUDENTS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const students = [];
    for (let i = 1; i < data.length; i++) {
      if (!data[i][0] || !data[i][1] || !data[i][2] || !data[i][3]) continue;
      const student = { studentId: data[i][1], name: data[i][2], class: data[i][3] };
      if (session.userType === 'parent') {
        if (session.studentIds.includes(data[i][1].toString())) students.push(student);
      } else if (session.userType === 'teacher') {
        if (session.assignedClasses.length === 0 || session.assignedClasses.includes(data[i][3])) students.push(student);
      }
    }
    return createResponse_(true, 'Students retrieved', { students });
  } catch(error) { logError_('getStudents', error); return createResponse_(false, 'Error retrieving students'); }
}

function getLogs_(session, params) {
  try {
    const ss    = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const sheet = ss.getSheetByName(LOGS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const logs  = [];
    let start = null, end = null;
    if (params.startDate) start = new Date(params.startDate + 'T00:00:00+08:00');
    if (params.endDate)   end   = new Date(params.endDate   + 'T23:59:59+08:00');
    for (let i = 1; i < data.length; i++) {
      const logDate      = new Date(data[i][0]);
      const logStudentId = data[i][2].toString();
      const logClass     = data[i][4];
      if (start && logDate < start) continue;
      if (end   && logDate > end)   continue;
      let include = false;
      if (session.userType === 'parent') {
        include = session.studentIds.includes(logStudentId);
      } else if (session.userType === 'teacher') {
        include = session.assignedClasses.length === 0 || session.assignedClasses.includes(logClass);
        if (include && params.studentId) include = logStudentId === params.studentId;
        if (include && params.class)     include = logClass === params.class;
      }
      if (include) logs.push({ timestamp: Utilities.formatDate(logDate, PH_TIMEZONE, 'yyyy-MM-dd HH:mm:ss'), studentId: data[i][2], name: data[i][3], class: data[i][4], status: data[i][5] });
    }
    return createResponse_(true, 'Logs retrieved', { logs });
  } catch(error) { logError_('getLogs', error); return createResponse_(false, 'Error retrieving logs'); }
}

function getClasses_(session) {
  try {
    const ss    = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const sheet = ss.getSheetByName(STUDENTS_SHEET_NAME);
    const data  = sheet.getDataRange().getValues();
    const set   = new Set();
    for (let i = 1; i < data.length; i++) {
      if (!data[i][3]) continue;
      if (session.userType === 'parent') {
        if (session.studentIds.includes(data[i][1].toString())) set.add(data[i][3]);
      } else if (session.userType === 'teacher') {
        if (session.assignedClasses.length === 0 || session.assignedClasses.includes(data[i][3])) set.add(data[i][3]);
      }
    }
    return createResponse_(true, 'Classes retrieved', { classes: Array.from(set).sort() });
  } catch(error) { logError_('getClasses', error); return createResponse_(false, 'Error retrieving classes'); }
}

function getDashboardStats_(session, params) {
  try {
    const ss_students   = SpreadsheetApp.openById(STUDENTS_SHEET_ID);
    const studentsSheet = ss_students.getSheetByName(STUDENTS_SHEET_NAME);
    const studentData   = studentsSheet.getDataRange().getValues();
    const students = [];
    for (let i = 1; i < studentData.length; i++) {
      if (!studentData[i][0] || !studentData[i][1] || !studentData[i][2] || !studentData[i][3]) continue;
      const student = { studentId: studentData[i][1], name: studentData[i][2], class: studentData[i][3] };
      if (session.userType === 'parent') {
        if (session.studentIds.includes(studentData[i][1].toString())) students.push(student);
      } else if (session.userType === 'teacher') {
        if (session.assignedClasses.length === 0 || session.assignedClasses.includes(studentData[i][3])) students.push(student);
      }
    }
    const ss_logs   = SpreadsheetApp.openById(LOGS_SHEET_ID);
    const logsSheet = ss_logs.getSheetByName(LOGS_SHEET_NAME);
    const logData   = logsSheet.getDataRange().getValues();
    let start = null, end = null;
    if (params.startDate) start = new Date(params.startDate + 'T00:00:00+08:00');
    if (params.endDate)   end   = new Date(params.endDate   + 'T23:59:59+08:00');
    const logs = [];
    for (let i = 1; i < logData.length; i++) {
      const logDate      = new Date(logData[i][0]);
      const logStudentId = logData[i][2].toString();
      const logClass     = logData[i][4];
      if (start && logDate < start) continue;
      if (end   && logDate > end)   continue;
      let include = false;
      if (session.userType === 'parent') {
        include = session.studentIds.includes(logStudentId);
      } else if (session.userType === 'teacher') {
        include = session.assignedClasses.length === 0 || session.assignedClasses.includes(logClass);
      }
      if (include) logs.push({ timestamp: Utilities.formatDate(logDate, PH_TIMEZONE, 'yyyy-MM-dd HH:mm:ss'), studentId: logData[i][2], name: logData[i][3], class: logData[i][4], status: logData[i][5] });
    }
    const todayPhStr   = Utilities.formatDate(new Date(), PH_TIMEZONE, 'yyyy-MM-dd');
    const todayLogs    = logs.filter(l => l.timestamp.startsWith(todayPhStr));
    const presentToday = new Set();
    todayLogs.forEach(l => { if (l.status==='IN') presentToday.add(l.studentId); });
    const stats = {
      totalStudents: students.length, presentToday: presentToday.size,
      absentToday: students.length - presentToday.size,
      attendanceRate: students.length > 0 ? Math.round((presentToday.size/students.length)*100) : 0
    };
    return createResponse_(true, 'Dashboard stats retrieved', { stats, students, logs });
  } catch(error) { logError_('getDashboardStats', error); return createResponse_(false, 'Error retrieving dashboard stats'); }
}

function getLiveCounts_(session) {
  try {
    const sData = SpreadsheetApp.openById(STUDENTS_SHEET_ID).getSheetByName(STUDENTS_SHEET_NAME).getDataRange().getValues();
    const ids = new Set();
    for (let i = 1; i < sData.length; i++) {
      if (!sData[i][1] || !sData[i][3]) continue;
      const id = sData[i][1].toString(), cls = sData[i][3];
      if (session.userType === 'parent' ? session.studentIds.includes(id)
          : (session.assignedClasses.length === 0 || session.assignedClasses.includes(cls))) ids.add(id);
    }
    const lData = SpreadsheetApp.openById(LOGS_SHEET_ID).getSheetByName(LOGS_SHEET_NAME).getDataRange().getValues();
    const today = getPhTodayMidnight_(), tmr = getPhTomorrowMidnight_(), present = new Set();
    for (let i = lData.length - 1; i >= 1; i--) {
      const d = new Date(lData[i][0]);
      if (d < today) break; // chronological sheet — stop once we pass today
      if (d < tmr && ids.has(lData[i][2].toString()) && lData[i][5] === 'IN') present.add(lData[i][2].toString());
    }
    return createResponse_(true, 'Live counts', { total: ids.size, present: present.size, timestamp: Math.floor(Date.now()/1000) });
  } catch(e) { logError_('getLiveCounts', e); return createResponse_(false, 'Error'); }
}
// ========================================================
// UTILITIES
// ========================================================
function sanitizeForJson_(str) {
  if (!str) return '';
  return str.toString()
    .normalize('NFC')
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .replace(/\\/g, '')
    .replace(/"/g, "'");
}

function createResponse_(success, message, data) {
  const response = { success, message, timestamp: new Date().toISOString() };
  if (data) Object.assign(response, data);
  return ContentService.createTextOutput(JSON.stringify(response)).setMimeType(ContentService.MimeType.JSON);
}

function logActivity_(action, identifier, details) {
  try { Logger.log('[' + action + '] ' + identifier + ': ' + details); } catch(_) {}
}

function logError_(fn, error) {
  Logger.log('ERROR in ' + fn + ': ' + error);
  if (error.stack) Logger.log(error.stack);
}

function clearAllRLKeys() {
  ownerOnly_();
  const props = PropertiesService.getScriptProperties().getProperties();
  const toDelete = Object.keys(props).filter(k => k.startsWith('RL_') || k.startsWith('BF_'));
  toDelete.forEach(k => PropertiesService.getScriptProperties().deleteProperty(k));
  Logger.log('Deleted ' + toDelete.length + ' keys');
}

// ========================================================
// MESSENGER PARENT ALERTS
// Script Properties needed: BOT_SECRET, WORKER_URL
// Sheet "ParentLinks": Code | PSID | StudentId | Status | CreatedAt | ReviewedAt | ReviewedBy
// ========================================================

const LINKS_SHEET_NAME   = 'ParentLinks';
const PENDING_EXPIRY_MS  = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_MAX_PENDING  = 2; // change in the tech admin panel
const DEFAULT_MAX_APPROVED = 5;
const SENDS_PER_REQUEST  = 20; // keeps each Worker call under its outgoing-request limit

// Run once. Also triggers the authorization prompt for UrlFetchApp.
function createParentLinksSheet() {
  ownerOnly_();
  const ss = SpreadsheetApp.openById(USERS_SHEET_ID);
  let sheet = ss.getSheetByName(LINKS_SHEET_NAME);
  if (!sheet) sheet = ss.insertSheet(LINKS_SHEET_NAME);
  sheet.getRange('A:C').setNumberFormat('@'); // long IDs must stay text
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(['Code','PSID','StudentId','Status','CreatedAt','ReviewedAt','ReviewedBy']);
    sheet.setFrozenRows(1);
  }
  Logger.log('ParentLinks sheet ready.');
}

function linksSheet_() {
  return SpreadsheetApp.openById(USERS_SHEET_ID).getSheetByName(LINKS_SHEET_NAME);
}

// Returns objects with 'row' = sheet row number
function readLinks_(sheet) {
  return sheet.getDataRange().getValues().slice(1).map((r, i) => ({
    row: i + 2,
    code: String(r[0]), psid: String(r[1]), studentId: String(r[2]).trim(),
    status: String(r[3]), createdAt: new Date(r[4])
  }));
}

function isLivePending_(link) {
  return link.status === 'pending' && Date.now() - link.createdAt.getTime() < PENDING_EXPIRY_MS;
}

function withLock_(fn) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try { const out = fn(); SpreadsheetApp.flush(); return out; }
  finally { lock.releaseLock(); }
}

function verifyBotSecret_(provided) {
  const secret = PropertiesService.getScriptProperties().getProperty('BOT_SECRET');
  return !!secret && provided === secret;
}

// Never reveals whether the student ID exists
function botRegister_(psid, studentId) {
  try {
    psid = String(psid || ''); studentId = String(studentId || '').trim();
    if (!/^\d{5,30}$/.test(psid) || !/^\d{4,20}$/.test(studentId)) return createResponse_(false, 'Invalid request');
    if (!checkRateLimit_('bot_' + psid, 'login').allowed) return createResponse_(false, 'Rate limit exceeded.');
    if (!PropertiesService.getScriptProperties().getProperty('CONSENT_' + psid)) {
      return createResponse_(true, 'Consent needed', { state: 'consent' });
    }
    return withLock_(() => {
      const sheet = linksSheet_();
      const links = readLinks_(sheet);
      const mine  = links.filter(l => l.psid === psid);

      const cache = CacheService.getScriptCache();
      // Only accept an LRN right after Register or Edit, once
      if (!cache.get('AWAIT_' + psid)) return createResponse_(true, 'Press Register first', { state: 'idle' });
      cache.remove('AWAIT_' + psid);

      // "Edit ID": the new ID replaces the pending one the parent picked
      const editing = cache.get('EDIT_' + psid);
      if (editing) {
        cache.remove('EDIT_' + psid);
        if (editing !== studentId) {
          mine.filter(l => l.studentId === editing && isLivePending_(l)).forEach(l => {
            sheet.getRange(l.row, 4).setValue('cancelled');
            l.status = 'cancelled';
          });
        }
      }
      if (mine.some(l => l.studentId === studentId && l.status === 'approved')) {
        return createResponse_(true, 'Already approved', { state: 'approved' });
      }
      const same = mine.find(l => l.studentId === studentId && isLivePending_(l));
      if (same) return createResponse_(true, 'Pending', { state: 'pending', code: same.code });
      if (new Set(mine.filter(l => l.status === 'approved').map(l => l.studentId)).size >= botLimit_('MAX_APPROVED', DEFAULT_MAX_APPROVED)) {
        return createResponse_(true, 'Approved limit', { state: 'full', max: botLimit_('MAX_APPROVED', DEFAULT_MAX_APPROVED) });
      }
      if (mine.filter(isLivePending_).length >= botLimit_('MAX_PENDING', DEFAULT_MAX_PENDING)) {
        return createResponse_(true, 'Too many pending', { state: 'limit', max: botLimit_('MAX_PENDING', DEFAULT_MAX_PENDING) });
      }
      const used = new Set(links.filter(isLivePending_).map(l => l.code));
      let code;
      do { code = String(Math.floor(100000 + Math.random() * 900000)); } while (used.has(code));
      const range = sheet.getRange(sheet.getLastRow() + 1, 1, 1, 7);
      range.setNumberFormats([['@','@','@','@','yyyy-mm-dd hh:mm:ss','yyyy-mm-dd hh:mm:ss','@']]);
      range.setValues([[code, psid, studentId, 'pending', new Date(), '', '']]);
      return createResponse_(true, 'Pending', { state: 'pending', code });
    });
  } catch (error) { logError_('botRegister', error); return createResponse_(false, 'Error'); }
}

// Latest request per student. Names are shown only once approved.
function botStatus_(psid) {
  try {
    psid = String(psid || '');
    const students = studentMap_();
    const latest = {};
    readLinks_(linksSheet_()).filter(l => l.psid === psid).forEach(l => { latest[l.studentId] = l; });
    const items = Object.values(latest)
      .filter(l => l.status === 'approved' || isLivePending_(l))
      .map(l => ({
        studentId: l.studentId, status: l.status,
        code: l.status === 'pending' ? l.code : null,
        name: l.status === 'approved' && students[l.studentId] ? students[l.studentId].name : null
      }));
    return createResponse_(true, 'Status', { items });
  } catch (error) { logError_('botStatus', error); return createResponse_(false, 'Error'); }
}

function botCancel_(psid, studentId) {
  try {
    psid = String(psid || ''); studentId = String(studentId || '').trim();
    return withLock_(() => {
      const sheet = linksSheet_();
      const pending = readLinks_(sheet).filter(l => l.psid === psid && l.studentId === studentId && isLivePending_(l));
      pending.forEach(l => sheet.getRange(l.row, 4).setValue('cancelled'));
      CacheService.getScriptCache().remove('EDIT_' + psid);
      return createResponse_(true, 'Cancel', { state: pending.length ? 'cancelled' : 'gone' });
    });
  } catch (error) { logError_('botCancel', error); return createResponse_(false, 'Error'); }
}

// studentId = the pending ID to replace (kept 10 minutes). Empty clears it.
function botEditStart_(psid, studentId) {
  try {
    psid = String(psid || ''); studentId = String(studentId || '').trim();
    const cache = CacheService.getScriptCache();
    if (!studentId) { cache.remove('EDIT_' + psid); cache.put('AWAIT_' + psid, '1', 600); return createResponse_(true, 'Waiting'); }
    const found = readLinks_(linksSheet_()).some(l => l.psid === psid && l.studentId === studentId && isLivePending_(l));
    if (found) { cache.put('EDIT_' + psid, studentId, 600); cache.put('AWAIT_' + psid, '1', 600); }
    return createResponse_(true, 'Edit', { state: found ? 'ready' : 'gone' });
  } catch (error) { logError_('botEditStart', error); return createResponse_(false, 'Error'); }
}

function botUnsubscribe_(psid) {
  try {
    psid = String(psid || '');
    return withLock_(() => {
      const sheet = linksSheet_();
      readLinks_(sheet).filter(l => l.psid === psid && (l.status === 'approved' || l.status === 'pending'))
        .forEach(l => sheet.getRange(l.row, 4).setValue('removed'));
      return createResponse_(true, 'Unsubscribed');
    });
  } catch (error) { logError_('botUnsubscribe', error); return createResponse_(false, 'Error'); }
}

function studentMap_() {
  const data = SpreadsheetApp.openById(STUDENTS_SHEET_ID).getSheetByName(STUDENTS_SHEET_NAME).getDataRange().getValues();
  const map = {};
  for (let i = 1; i < data.length; i++) {
    const id = String(data[i][1]).trim();
    if (id) map[id] = { name: String(data[i][2]), class: String(data[i][3]) };
  }
  return map;
}

// Admins see everything. Teachers see their assigned classes (none assigned = all).
function canManage_(session, student) {
  if (session.userType === 'admin') return true;
  if (session.userType !== 'teacher') return false;
  if (session.assignedClasses.length === 0) return true;
  return !!student && session.assignedClasses.includes(student.class);
}

function getParentLinks_(session) {
  try {
    if (session.userType !== 'admin' && session.userType !== 'teacher') return createResponse_(false, 'Not allowed');
    const students = studentMap_();
    const links = readLinks_(linksSheet_())
      .filter(l => l.status !== 'pending' || isLivePending_(l))
      .filter(l => canManage_(session, students[l.studentId]))
      .map(l => ({
        row: l.row, code: l.code, studentId: l.studentId, status: l.status,
        name:  students[l.studentId] ? students[l.studentId].name : null,
        class: students[l.studentId] ? students[l.studentId].class : null,
        psidLast4: l.psid.slice(-4),
        createdAt: Utilities.formatDate(l.createdAt, PH_TIMEZONE, 'yyyy-MM-dd HH:mm')
      }))
      .reverse();
    return createResponse_(true, 'Parent links', { links });
  } catch (error) { logError_('getParentLinks', error); return createResponse_(false, 'Error retrieving parent requests'); }
}

function reviewParentLink_(session, code, row, decision) {
  let approval = null;
  try {
    if (!['approved','rejected','removed'].includes(decision)) return createResponse_(false, 'Invalid decision');
    const result = withLock_(() => {
      const sheet = linksSheet_();
      const link = readLinks_(sheet).find(l => l.row === Number(row) && l.code === String(code));
      if (!link) return createResponse_(false, 'Request not found. Refresh and try again.');
      const student = studentMap_()[link.studentId];
      if (!canManage_(session, student)) return createResponse_(false, 'Not allowed');
      if (decision === 'approved' && (!isLivePending_(link) || !student)) {
        return createResponse_(false, student ? 'Request is no longer pending' : 'No student has this ID');
      }
      if (decision === 'approved') {
        const approvedIds = new Set(readLinks_(sheet).filter(l => l.psid === link.psid && l.status === 'approved').map(l => l.studentId));
        if (!approvedIds.has(link.studentId) && approvedIds.size >= botLimit_('MAX_APPROVED', DEFAULT_MAX_APPROVED)) {
          return createResponse_(false, 'This parent has reached the approved children limit');
        }
      }
      sheet.getRange(link.row, 4).setValue(decision);
      sheet.getRange(link.row, 6, 1, 2).setValues([[new Date(), session.username]]);
      logActivity_('ParentLink', session.username, decision + ' ' + link.studentId);
      if (decision === 'approved') approval = { psid: link.psid, name: student.name, lang: PropertiesService.getScriptProperties().getProperty('LANG_' + link.psid) || 'en' };
      return createResponse_(true, 'Updated');
    });
    if (approval) callWorker_({ approved: [approval] }); // outside the lock
    return result;
  } catch (error) { logError_('reviewParentLink', error); return createResponse_(false, 'Error updating request'); }
}

// Never throws: a bot problem must not fail a tap or an approval.
function callWorker_(body) {
  try {
    const props = PropertiesService.getScriptProperties();
    const url = workerBase_(), secret = props.getProperty('BOT_SECRET');
    if (!url || !secret) return;
    const res = UrlFetchApp.fetch(url + '/notify', {
      method: 'post', contentType: 'application/json',
      headers: { 'X-Bot-Secret': secret },
      payload: JSON.stringify(body),
      muteHttpExceptions: true
    });
    if (res.getResponseCode() >= 300) Logger.log('notify failed: ' + res.getResponseCode());
  } catch (error) { logError_('callWorker', error); }
}

// events: [{ studentId, name, status, unixTime }]. Never throws: a bot problem must not fail a tap.
function notifyParents_(events) {
  try {
    const props = PropertiesService.getScriptProperties();
    const url = workerBase_(), secret = props.getProperty('BOT_SECRET');
    const sheet = url && secret ? linksSheet_() : null;
    if (!sheet || !events.length || props.getProperty('ALERTS_ENABLED') === 'false') return;
    const langs = props.getProperties();

    const parents = {};
    readLinks_(sheet).filter(l => l.status === 'approved').forEach(l => {
      (parents[l.studentId] = parents[l.studentId] || []).push(l.psid);
    });

    const today = Utilities.formatDate(new Date(), PH_TIMEZONE, 'yyyy-MM-dd');
    const messages = [];
    events.forEach(ev => {
      const when = utcSecondsToDate_(ev.unixTime);
      if (Utilities.formatDate(when, PH_TIMEZONE, 'yyyy-MM-dd') !== today) return; // skip old offline taps
      (parents[String(ev.studentId).trim()] || []).forEach(psid => messages.push({
        psids: [psid], lang: langs['LANG_' + psid] || 'en', name: String(ev.name), status: String(ev.status),
        time: Utilities.formatDate(when, PH_TIMEZONE, 'h:mm a')
      }));
    });

    for (let i = 0; i < messages.length; i += SENDS_PER_REQUEST) {
      callWorker_({ events: messages.slice(i, i + SENDS_PER_REQUEST) });
    }
  } catch (error) { logError_('notifyParents', error); }
}

function botLimit_(key, fallback) {
  return parseInt(PropertiesService.getScriptProperties().getProperty(key), 10) || fallback;
}

function botDisconnect_(psid, studentId) {
  try {
    psid = String(psid || ''); studentId = String(studentId || '').trim();
    return withLock_(() => {
      const sheet = linksSheet_();
      const mine = readLinks_(sheet).filter(l => l.psid === psid && l.studentId === studentId && l.status === 'approved');
      mine.forEach(l => sheet.getRange(l.row, 4).setValue('removed'));
      return createResponse_(true, 'Disconnect', { state: mine.length ? 'removed' : 'gone' });
    });
  } catch (error) { logError_('botDisconnect', error); return createResponse_(false, 'Error'); }
}

function botGetLang_(psid) {
  const lang = PropertiesService.getScriptProperties().getProperty('LANG_' + String(psid || ''));
  const consent = !!PropertiesService.getScriptProperties().getProperty('CONSENT_' + String(psid || ''));
  const awaiting = !!CacheService.getScriptCache().get('AWAIT_' + String(psid || ''));
  return createResponse_(true, 'Language', { lang: lang || null, consent, awaiting });
}

// The parent left the "type the LRN" step
function botIdle_(psid) {
  const cache = CacheService.getScriptCache();
  cache.remove('AWAIT_' + String(psid || ''));
  cache.remove('EDIT_' + String(psid || ''));
  return createResponse_(true, 'Idle');
}

// The Worker address only, even if someone saved the /webhook link
function workerBase_() {
  const url = String(PropertiesService.getScriptProperties().getProperty('WORKER_URL') || '').trim();
  return (url.match(/^https:\/\/[^\/?#]+/) || [''])[0];
}

// Used by the Worker's /check page. Contains no secrets or personal data.
function botHealth_(workerUrl) {
  const props = PropertiesService.getScriptProperties();
  const sheet = linksSheet_();
  const links = sheet ? readLinks_(sheet) : [];
  let callBack = 'Skipped: WORKER_URL is not set';
  if (workerBase_()) {
    try {
      const code = UrlFetchApp.fetch(workerBase_() + '/notify', {
        method: 'post', contentType: 'application/json', muteHttpExceptions: true,
        headers: { 'X-Bot-Secret': props.getProperty('BOT_SECRET') }, payload: '{}'
      }).getResponseCode();
      callBack = code === 202 ? 'OK' : 'FAILED with code ' + code;
    } catch (error) { callBack = 'FAILED: ' + error.message; }
  }
  return createResponse_(true, 'Health', {
    scriptVersion: '2026-12-26b',
    parentLinksSheet: !!sheet,
    workerUrlMatches: workerBase_() === String(workerUrl),
    scriptCanReachWorker: callBack,
    alertsEnabled: props.getProperty('ALERTS_ENABLED') !== 'false',
    approvedLinks: links.filter(l => l.status === 'approved').length,
    pendingLinks: links.filter(isLivePending_).length
  });
}

// When this Messenger account agreed to the Terms and Privacy Policy
function botConsent_(psid) {
  if (!/^\d{5,30}$/.test(String(psid))) return createResponse_(false, 'Invalid request');
  PropertiesService.getScriptProperties().setProperty('CONSENT_' + psid, new Date().toISOString());
  return createResponse_(true, 'Consent saved');
}

function botSetLang_(psid, lang) {
  if (!/^\d{5,30}$/.test(String(psid)) || !['en','tl'].includes(lang)) return createResponse_(false, 'Invalid request');
  PropertiesService.getScriptProperties().setProperty('LANG_' + psid, lang);
  return createResponse_(true, 'Language saved');
}

// ========================================================
// PORTAL USER MANAGEMENT (teachers and parents)
// ========================================================
function deleteSessionsFor_(username) {
  const sheet = SpreadsheetApp.openById(SESSIONS_SHEET_ID).getSheetByName(SESSIONS_SHEET_NAME);
  const data = sheet.getDataRange().getValues();
  for (let i = data.length - 1; i >= 1; i--) if (data[i][1] === username) sheet.deleteRow(i + 1);
}

function portalGetUsers_(session) {
  if (session.userType !== 'admin') return createResponse_(false, 'Not allowed');
  const unwrap = r => JSON.parse(r.getContent());
  const users = unwrap(adminGetUsers_()), students = unwrap(adminGetStudents_()), classes = unwrap(adminGetAvailableClasses_());
  if (!users.success || !students.success || !classes.success) return createResponse_(false, 'Error retrieving users');
  return createResponse_(true, 'Users', { users: users.users, students: students.students, classes: classes.classes,
    messengers: messengerList_(students.students) });
}

// Admin accounts can only be changed in the tech admin panel
function findUserType_(username) {
  const data = SpreadsheetApp.openById(USERS_SHEET_ID).getSheetByName(USERS_SHEET_NAME).getDataRange().getValues();
  const row = data.slice(1).find(r => r[0] === username);
  return row ? row[2] : null;
}

function portalSaveUser_(user, isNew) {
  if (!user || !['teacher','parent'].includes(user.userType)) return createResponse_(false, 'Role must be teacher or parent');
  if (isNew) return adminCreateUser_(user);
  if (findUserType_(user.username) === 'admin') return createResponse_(false, 'Admin accounts are managed by the tech admin');
  const out = adminUpdateUser_(user);
  deleteSessionsFor_(user.username);
  return out;
}

function portalDeleteUser_(username) {
  if (findUserType_(username) === 'admin') return createResponse_(false, 'Admin accounts are managed by the tech admin');
  deleteSessionsFor_(username);
  return adminDeleteUser_(username);
}

// ========================================================
// DATA DELETION (portal admins only). Permanent.
// ========================================================
// One entry per Messenger account, so the admin can recognise who it is
function messengerList_(students) {
  const names = {};
  students.forEach(s => names[s.studentId] = s.name);
  const byPsid = {};
  const sheet = linksSheet_();
  if (sheet) readLinks_(sheet).filter(l => l.psid).forEach(l => {
    (byPsid[l.psid] = byPsid[l.psid] || []).push({ studentId: l.studentId, name: names[l.studentId] || '', status: l.status, code: l.code });
  });
  Object.keys(PropertiesService.getScriptProperties().getProperties())
    .map(k => (k.match(/^(?:LANG|CONSENT)_(\d+)$/) || [])[1]).filter(Boolean)
    .forEach(id => byPsid[id] = byPsid[id] || []);
  return Object.keys(byPsid).map(psid => ({ psid, items: byPsid[psid] }));
}

// Deletes matching rows, bottom up, one call per block of neighbouring rows
function deleteRowsWhere_(sheet, matches) {
  const data = sheet.getDataRange().getValues();
  let count = 0;
  for (let i = data.length - 1; i >= 1; i--) {
    if (!matches(data[i])) continue;
    let start = i;
    while (start > 1 && matches(data[start - 1])) start--;
    const n = i - start + 1;
    // Sheets refuses to delete every non-frozen row, so keep a spare one
    if (sheet.getMaxRows() - n <= 1) sheet.insertRowAfter(sheet.getMaxRows());
    sheet.deleteRows(start + 1, n);
    count += n;
    i = start;
  }
  return count;
}

function deleteStudentData_(id) {
  const same = v => String(v).trim() === id;
  const linksSheet = linksSheet_();
  if (linksSheet) deleteRowsWhere_(linksSheet, r => same(r[2]));

  // Unlink from parent accounts and sign them out
  const users = SpreadsheetApp.openById(USERS_SHEET_ID).getSheetByName(USERS_SHEET_NAME);
  users.getDataRange().getValues().forEach((r, i) => {
    if (i === 0) return;
    const ids = parseStudentIds_(r[4]).map(String);
    if (!ids.some(same)) return;
    users.getRange(i + 1, 5).setValue(serializeStudentIds_(ids.filter(x => !same(x))));
    deleteSessionsFor_(r[0]);
  });

  const logs = deleteRowsWhere_(SpreadsheetApp.openById(LOGS_SHEET_ID).getSheetByName(LOGS_SHEET_NAME), r => same(r[2]));
  // The student record goes last, so an interrupted run can simply be repeated
  const records = deleteRowsWhere_(SpreadsheetApp.openById(STUDENTS_SHEET_ID).getSheetByName(STUDENTS_SHEET_NAME), r => same(r[1]));
  CacheService.getScriptCache().remove('PUBLIC_LIVE_STATS');
  return records + logs;
}

function deleteMessengerData_(psid) {
  const sheet = linksSheet_();
  const count = sheet ? deleteRowsWhere_(sheet, r => String(r[1]) === psid) : 0;
  PropertiesService.getScriptProperties().deleteProperty('LANG_' + psid);
  PropertiesService.getScriptProperties().deleteProperty('CONSENT_' + psid);
  CacheService.getScriptCache().remove('EDIT_' + psid);
  return count;
}

function portalDeleteData_(session, type, id) {
  try {
    if (session.userType !== 'admin') return createResponse_(false, 'Not allowed');
    id = String(id || '').trim();
    if (!id) return createResponse_(false, 'Nothing selected');
    if (type === 'parent') {
      const users = SpreadsheetApp.openById(USERS_SHEET_ID).getSheetByName(USERS_SHEET_NAME).getDataRange().getValues();
      const row = users.slice(1).find(r => String(r[0]) === id);
      if (!row || row[2] !== 'parent') return createResponse_(false, 'Parent account not found');
      deleteSessionsFor_(row[0]);
      return adminDeleteUser_(row[0]);
    }
    if (type !== 'student' && type !== 'messenger') return createResponse_(false, 'Invalid type');
    return withLock_(() => {
      const count = type === 'student' ? deleteStudentData_(id) : deleteMessengerData_(id);
      logActivity_('DeleteData', session.username, type);
      return createResponse_(true, 'Data deleted', { count });
    });
  } catch (error) { logError_('portalDeleteData', error); return createResponse_(false, 'Deletion did not finish. Try again.'); }
}

// Blocks web visitors from running editor-only setup functions
function ownerOnly_() {
  const active = Session.getActiveUser().getEmail();
  if (!active || active !== Session.getEffectiveUser().getEmail()) throw new Error('Not allowed');
}

// ========================================================
// MANUAL ATTENDANCE (portal admin page: typed, pasted or scanned by phone NFC)
// ========================================================

// Read from the sheet each time, so a change by the admin applies right away
function advisoryClasses_(username) {
  const rows = SpreadsheetApp.openById(USERS_SHEET_ID).getSheetByName(USERS_SHEET_NAME).getDataRange().getValues();
  const row = rows.slice(1).find(r => r[0] === username && r[2] === 'teacher');
  try { return row && row[6] ? JSON.parse(row[6]).map(c => String(c).trim()) : []; } catch (_) { return []; }
}

function portalRoster_(session) {
  if (session.userType !== 'admin' && session.userType !== 'teacher') return createResponse_(false, 'Not allowed');
  const advisory = session.userType === 'teacher' ? advisoryClasses_(session.username) : null; // null = admin, all classes
  const data = SpreadsheetApp.openById(STUDENTS_SHEET_ID).getSheetByName(STUDENTS_SHEET_NAME).getDataRange().getValues();
  const students = data.slice(1)
    .filter(r => r[1] && r[2] && (!advisory || advisory.includes(String(r[3]).trim())))
    .map(r => ({ cardUID: String(r[0]).trim(), studentId: String(r[1]).trim(), name: String(r[2]), class: String(r[3]) }));
  return createResponse_(true, 'Roster', { students, advisory });
}

// data.entries: [{ key, studentId, status: 'auto'|'IN'|'OUT', time: unix seconds of the tap, notify }]
// Rows are placed in time order because the status and live count functions read the sheet that way.
function portalMarkAttendance_(session, data) {
  if (session.userType !== 'admin') return createResponse_(false, 'Not allowed');
  try {
    const entries = Array.isArray(data.entries) ? data.entries : [];
    if (!entries.length || entries.length > 200) return createResponse_(false, 'Send 1 to 200 entries');

    const students = {};
    SpreadsheetApp.openById(STUDENTS_SHEET_ID).getSheetByName(STUDENTS_SHEET_NAME).getDataRange().getValues()
      .slice(1).forEach(r => { if (r[1] && r[2]) students[String(r[1]).trim()] = r; });

    const day = d => Utilities.formatDate(d, PH_TIMEZONE, 'yyyy-MM-dd');
    const results = [], alerts = [];
    withLock_(() => {
      const sheet = SpreadsheetApp.openById(LOGS_SHEET_ID).getSheetByName(LOGS_SHEET_NAME);
      const logs = sheet.getDataRange().getValues();
      const known = logs.slice(1).map(l => ({ id: String(l[2]).trim(), at: new Date(l[0]).getTime(), status: l[5] }));
      const inserts = {}; // sheet row to insert after -> new rows

      entries.slice().sort((a, b) => a.time - b.time).forEach(e => {
        const id = String(e.studentId).trim();
        const student = students[id];
        const when = utcSecondsToDate_(Number(e.time));
        const reply = (saved, extra) => results.push(Object.assign({ key: e.key, studentId: id, name: student ? String(student[2]) : '', saved }, extra));
        if (!student) return reply(false, { note: 'Unknown student ID' });
        if (!['auto', 'IN', 'OUT'].includes(e.status)) return reply(false, { note: 'Invalid status' });
        if (!Number(e.time) || isNaN(when.getTime()) || when.getTime() > Date.now() + 5 * 60 * 1000) return reply(false, { note: 'Time is in the future. Check the phone clock.' });

        const at = when.getTime();
        const mine = known.filter(k => k.id === id && day(new Date(k.at)) === day(when)).sort((a, b) => a.at - b.at);
        // Same tap sent twice, for example after a weak signal
        if (mine.some(k => Math.floor(k.at / 1000) === Math.floor(at / 1000))) return reply(false, { note: 'Already saved' });
        const earlier = mine.filter(k => k.at < at);
        const last = earlier[earlier.length - 1];
        const status = e.status !== 'auto' ? e.status : (last && last.status === 'IN' ? 'OUT' : 'IN');
        // IN then OUT is allowed at any time. Only the same status again within a minute is skipped.
        if (last && last.status === status && at - last.at < 60000) return reply(false, { note: 'Already ' + status });

        let after = logs.length;
        while (after > 1 && new Date(logs[after - 1][0]).getTime() > at) after--;
        (inserts[after] = inserts[after] || []).push([when, student[0], student[1], student[2], student[3], status, 'manual:' + session.username]);
        known.push({ id, at, status });
        reply(true, { status });
        if (e.notify !== false) alerts.push({ studentId: id, name: String(student[2]), status, unixTime: Math.floor(at / 1000) });
      });

      // Bottom first, so the row numbers above stay correct
      Object.keys(inserts).map(Number).sort((a, b) => b - a).forEach(after => {
        const rows = inserts[after];
        sheet.insertRowsAfter(after, rows.length);
        sheet.getRange(after + 1, 1, rows.length, 7).setValues(rows);
      });
    });

    logActivity_('Manual', session.username, results.filter(r => r.saved).length + ' record(s)');
    notifyParents_(alerts); // only today's entries reach parents
    return createResponse_(true, 'Saved', { results });
  } catch (error) { logError_('portalMarkAttendance', error); return createResponse_(false, 'Error saving attendance'); }
}

// Add or edit a student (portal admins). The student ID cannot change because
// logs, parent accounts and Messenger links all point to it.
function portalSaveStudent_(session, student, isNew) {
  if (session.userType !== 'admin' && session.userType !== 'teacher') return createResponse_(false, 'Not allowed');
  try {
    // A leading = + - @ would be read by Sheets as a formula
    const clean = (v, max) => sanitizeString_(String(v || ''), max).replace(/^[=+\-@\s]+/, '');
    const id = clean(student && student.studentId, 64);
    const name = clean(student && student.name, 128);
    const cls = clean(student && student.class, 64);
    const card = clean(student && student.cardUID, 64).toUpperCase();
    if (!/^[A-Za-z0-9\-]+$/.test(id) || !name || !cls || !card) return createResponse_(false, 'Fill in student ID, name, class and card number');
    const key = v => String(v).toUpperCase().replace(/[^0-9A-Z]/g, '');
    const advisory = session.userType === 'teacher' ? advisoryClasses_(session.username) : null;
    if (advisory && !advisory.includes(cls)) return createResponse_(false, 'You can only use your advisory classes');

    return withLock_(() => {
      const sheet = SpreadsheetApp.openById(STUDENTS_SHEET_ID).getSheetByName(STUDENTS_SHEET_NAME);
      const data = sheet.getDataRange().getValues();
      let row = 0, owner = null;
      for (let i = 1; i < data.length; i++) {
        if (String(data[i][1]).trim() === id) row = i + 1;
        else if (data[i][0] && key(data[i][0]) === key(card)) owner = data[i][2];
      }
      if (isNew && row) return createResponse_(false, 'That student ID already exists');
      if (!isNew && !row) return createResponse_(false, 'Student not found. Refresh and try again.');
      // A teacher cannot take over or move a student from another class
      if (advisory && row && !isNew && !advisory.includes(String(data[row - 1][3]).trim())) return createResponse_(false, 'This student is not in your advisory class');
      if (owner !== null) return createResponse_(false, 'That card is already used by ' + (advisory ? 'another student' : owner));

      if (!row) { const last = sheet.getLastRow(); sheet.insertRowAfter(last); row = last + 1; }
      sheet.getRange(row, 1).setNumberFormat('@'); // keep card numbers as text
      if (isNew && id.charAt(0) === '0') sheet.getRange(row, 2).setNumberFormat('@'); // keep leading zeros
      if (isNew) sheet.getRange(row, 1, 1, 4).setValues([[card, id, name, cls]]);
      else {
        sheet.getRange(row, 1).setValue(card);
        sheet.getRange(row, 3, 1, 2).setValues([[name, cls]]);
      }
      CacheService.getScriptCache().remove('PUBLIC_LIVE_STATS');
      logActivity_('Student', session.username, (isNew ? 'added ' : 'edited ') + id);
      return createResponse_(true, 'Student saved');
    });
  } catch (error) { logError_('portalSaveStudent', error); return createResponse_(false, 'Error saving student'); }
}
