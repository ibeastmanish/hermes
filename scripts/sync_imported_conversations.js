// scripts/sync_imported_conversations.js
// Utility to inspect and synchronize imported Hermes/PGP conversations into Antigravity's conversation_summaries.db.

const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const USER_PROFILE = process.env.USERPROFILE || 'C:\\Users\\yajat';
const ANTIGRAVITY_DIR = path.join(USER_PROFILE, '.gemini', 'antigravity');
const DB_PATH = path.join(ANTIGRAVITY_DIR, 'conversation_summaries.db');
const BRAIN_DIR = path.join(ANTIGRAVITY_DIR, 'brain');
const CONVS_DIR = path.join(ANTIGRAVITY_DIR, 'conversations');

// Target workspace path & Antigravity URI format: ["file:///c%3A/Users/yajat/vscode%20projects/pgp"]
const TARGET_WORKSPACE = path.resolve(__dirname, '..');
function toWorkspaceUri(dirPath) {
  let posix = dirPath.replace(/\\/g, '/');
  if (/^[A-Za-z]:/.test(posix)) {
    posix = posix[0].toLowerCase() + '%3A' + posix.slice(2);
  }
  return 'file:///' + posix.split('/').map((seg, idx) => (idx === 0 ? seg : encodeURIComponent(seg))).join('/');
}
const TARGET_WORKSPACE_URI = toWorkspaceUri(TARGET_WORKSPACE);
const TARGET_WORKSPACE_URIS_JSON = JSON.stringify([TARGET_WORKSPACE_URI]);

function toSqliteTimestamp(ms) {
  const iso = new Date(Number.isFinite(ms) ? ms : Date.now()).toISOString();
  // Format as "YYYY-MM-DD HH:MM:SS.sss+00:00" to match Antigravity rows
  return iso.replace('T', ' ').replace('Z', '+00:00');
}

function cleanUserText(raw) {
  return String(raw || '')
    .replace(/<USER_REQUEST>/g, '')
    .replace(/<\/USER_REQUEST>/g, '')
    .replace(/<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/g, '')
    .replace(/<USER_SETTINGS_CHANGE>[\s\S]*?<\/USER_SETTINGS_CHANGE>/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

console.log('====================================================');
console.log('Antigravity Conversation Import & Synchronization');
console.log('====================================================');
console.log(`Database Path       : ${DB_PATH}`);
console.log(`Brain Directory     : ${BRAIN_DIR}`);
console.log(`Target Workspace URI: ${TARGET_WORKSPACE_URIS_JSON}`);
console.log('----------------------------------------------------');

if (!fs.existsSync(DB_PATH)) {
  console.error(`[ERROR] Database not found at ${DB_PATH}`);
  process.exit(1);
}

// 1. Create a safe backup before any modifications
const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
const backupPath = `${DB_PATH}.bak_${timestamp}`;
fs.copyFileSync(DB_PATH, backupPath);
console.log(`[BACKUP] Created backup at: ${backupPath}\n`);

// 2. Open database
let db;
try {
  db = new DatabaseSync(DB_PATH);
} catch (err) {
  console.error(`[ERROR] Failed to open database: ${err.message}`);
  console.error('Close VS Code / Antigravity completely before running this script so SQLite locks are released.');
  process.exit(1);
}

// 3. Verify expected schema ("conversation_summaries")
const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(t => t.name);
const summaryTable = tables.includes('conversation_summaries')
  ? 'conversation_summaries'
  : tables.find(n => /conversation|summary/i.test(n) && !n.includes('fts') && !n.includes('parent'));

if (!summaryTable) {
  console.error('[ERROR] Could not find conversation_summaries table.');
  db.close();
  process.exit(1);
}

const columns = db.prepare(`PRAGMA table_info("${summaryTable}")`).all();
const colNames = new Set(columns.map(c => c.name));
console.log(`[SCHEMA] Using "${summaryTable}" (${columns.length} columns)`);

// Discover project_id used by active rows for this workspace (if any)
let detectedProjectId = '';
if (colNames.has('project_id') && colNames.has('workspace_uris')) {
  const sample = db
    .prepare(`SELECT project_id FROM "${summaryTable}" WHERE workspace_uris = ? AND project_id != '' LIMIT 1`)
    .get(TARGET_WORKSPACE_URIS_JSON);
  if (sample && sample.project_id) {
    detectedProjectId = sample.project_id;
  }
}

// 4. Remap outdated workspace URIs / paths ('yajath' or 'pgp-software') to TARGET_WORKSPACE_URIS_JSON
if (colNames.has('workspace_uris')) {
  const rows = db.prepare(`SELECT conversation_id, workspace_uris FROM "${summaryTable}"`).all();
  const updateUriStmt = db.prepare(`UPDATE "${summaryTable}" SET workspace_uris = ? WHERE conversation_id = ?`);
  let updatedCount = 0;

  for (const row of rows) {
    const val = String(row.workspace_uris || '');
    const lower = val.toLowerCase();
    if (lower.includes('yajath') || lower.includes('pgp-software') || val === TARGET_WORKSPACE || val === TARGET_WORKSPACE.replace(/\\/g, '/')) {
      updateUriStmt.run(TARGET_WORKSPACE_URIS_JSON, row.conversation_id);
      updatedCount++;
    }
  }
  console.log(`[UPDATE] Remapped ${updatedCount} existing rows to ${TARGET_WORKSPACE_URIS_JSON}`);
}

// 5. Register unindexed top-level Hermes/PGP conversations from brain/
if (fs.existsSync(BRAIN_DIR)) {
  const existingIds = new Set(
    db.prepare(`SELECT conversation_id FROM "${summaryTable}"`).all().map(r => String(r.conversation_id))
  );

  const uuidDirs = fs
    .readdirSync(BRAIN_DIR, { withFileTypes: true })
    .filter(e => e.isDirectory() && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(e.name))
    .map(e => e.name);

  console.log(`[SCAN] Total UUID folders in brain/: ${uuidDirs.length}`);

  const candidateCols = [
    'conversation_id',
    'title',
    'preview',
    'step_count',
    'last_modified_time',
    'workspace_uris',
    'status',
    'source',
    'project_id',
    'agent_name',
    'parent_conversation_id',
    'nesting_depth',
    'battle_id',
    'winning_conversation_id',
    'not_fully_idle',
    'killed',
    'last_user_input_time',
    'last_user_input_step_index',
    'app_data_dir',
    'group_id',
  ].filter(c => colNames.has(c));

  const insertStmt = db.prepare(
    `INSERT INTO "${summaryTable}" (${candidateCols.map(c => `"${c}"`).join(', ')}) VALUES (${candidateCols.map(() => '?').join(', ')})`
  );

  let insertedCount = 0;
  let skippedSubagents = 0;
  let skippedUnrelated = 0;
  let missingConvDb = 0;

  for (const convId of uuidDirs) {
    if (existingIds.has(convId)) continue;

    const convFolder = path.join(BRAIN_DIR, convId);
    const transcriptPath = path.join(convFolder, '.system_generated', 'logs', 'transcript.jsonl');
    if (!fs.existsSync(transcriptPath)) continue;

    const raw = fs.readFileSync(transcriptPath, 'utf8');
    const lines = raw.split(/\r?\n/).filter(l => l.trim().length > 0);
    if (lines.length === 0) continue;

    let firstUser = null;
    let lastUserStep = -1;
    let lastUserMs = NaN;
    let lastStepMs = NaN;
    let stepCount = lines.length;

    for (const line of lines) {
      try {
        const obj = JSON.parse(line);
        const dt = obj.created_at ? Date.parse(obj.created_at) : NaN;
        if (Number.isFinite(dt)) lastStepMs = dt;
        if (obj.type === 'USER_INPUT' && obj.source === 'USER_EXPLICIT') {
          if (!firstUser) firstUser = obj;
          if (typeof obj.step_index === 'number') lastUserStep = obj.step_index;
          if (Number.isFinite(dt)) lastUserMs = dt;
        }
      } catch (_) {}
    }

    // Skip subagent/internal sessions with no explicit user prompt
    if (!firstUser) {
      skippedSubagents++;
      continue;
    }

    // Filter only Hermes / PGP / Aura project conversations so other projects don't pollute this workspace
    const sampleHead = raw.slice(0, 12000);
    if (!/hermes|pgp-software|vscode projects[\\\/]+pgp|\baura\b|tor-netdoc|\barti\b|onion/i.test(sampleHead)) {
      skippedUnrelated++;
      continue;
    }

    const folderStatMs = fs.statSync(convFolder).mtimeMs;
    const finalLastModifiedMs = Number.isFinite(lastStepMs) ? lastStepMs : folderStatMs;
    const finalUserInputMs = Number.isFinite(lastUserMs) ? lastUserMs : finalLastModifiedMs;
    const cleanedTitle = cleanUserText(firstUser.content).slice(0, 80) || `Imported Hermes Session ${convId.slice(0, 8)}`;

    const rowData = {
      conversation_id: convId,
      title: cleanedTitle,
      preview: cleanedTitle,
      step_count: stepCount,
      last_modified_time: toSqliteTimestamp(finalLastModifiedMs),
      workspace_uris: TARGET_WORKSPACE_URIS_JSON,
      status: 'CASCADE_RUN_STATUS_IDLE',
      source: '',
      project_id: detectedProjectId,
      agent_name: '',
      parent_conversation_id: '',
      nesting_depth: 0,
      battle_id: '',
      winning_conversation_id: '',
      not_fully_idle: 0,
      killed: 0,
      last_user_input_time: toSqliteTimestamp(finalUserInputMs),
      last_user_input_step_index: lastUserStep,
      app_data_dir: 'antigravity',
      group_id: '',
    };

    try {
      insertStmt.run(...candidateCols.map(c => rowData[c]));
      insertedCount++;
      if (!fs.existsSync(path.join(CONVS_DIR, `${convId}.db`))) {
        missingConvDb++;
      }
    } catch (err) {
      console.warn(`[WARN] Failed to insert ${convId}: ${err.message}`);
    }
  }

  console.log(`[INSERT] Registered ${insertedCount} Hermes/PGP conversations into ${summaryTable}.`);
  console.log(`[SKIP]   Subagent/system sessions: ${skippedSubagents}, non-Hermes projects: ${skippedUnrelated}.`);
  if (missingConvDb > 0) {
    console.warn(`[NOTE]   ${missingConvDb} registered summaries do not have matching files in conversations/<uuid>.db;`);
    console.warn(`         titles will index cleanly, though interactive reopening may require copying those .db files too.`);
  }
}

db.close();
console.log('\n====================================================');
console.log('Synchronization complete!');
console.log('Restart VS Code / Antigravity to reload the index.');
console.log('====================================================');
