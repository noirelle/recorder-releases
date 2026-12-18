#!/usr/bin/env node
/**
 * Recorder Launcher v1.0.0
 * Usage: node recorded.js
 * Automatically verifies (Ed25519 + SHA-256), updates, and launches the recorder.
 */
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/account/credentialStore.js
function runPowerShell(script, stdinText = "") {
  return (0, import_node_child_process.execFileSync)(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    {
      input: stdinText,
      encoding: "utf8",
      windowsHide: true,
      timeout: 8e3,
      stdio: ["pipe", "pipe", "pipe"]
    }
  ).trim();
}
function dpapiProtectBase64(rawBuffer) {
  const b64 = rawBuffer.toString("base64");
  const script = "Add-Type -AssemblyName System.Security; $raw = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); $enc = [System.Security.Cryptography.ProtectedData]::Protect($raw, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($enc)";
  return runPowerShell(script, b64);
}
function dpapiUnprotectBase64(protectedBase64) {
  const script = "Add-Type -AssemblyName System.Security; $enc = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); $raw = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($raw)";
  const plainB64 = runPowerShell(script, protectedBase64.trim());
  return Buffer.from(plainB64, "base64");
}
async function applyRestrictivePermissions(filePath) {
  const resolved = import_node_path.default.resolve(filePath);
  if (process.platform === "win32") {
    const user = process.env.USERNAME;
    if (!user) return;
    try {
      (0, import_node_child_process.execFileSync)(
        "icacls",
        [resolved, "/inheritance:r", "/grant:r", `${user}:(R,W)`],
        { windowsHide: true, timeout: 4e3, stdio: "ignore" }
      );
    } catch {
    }
    return;
  }
  try {
    await import_promises.default.chmod(resolved, 384);
  } catch {
  }
}
var import_node_child_process, import_node_crypto, import_node_fs, import_promises, import_node_os, import_node_path, DEFAULT_EXTERNAL_DIR, ExternalCredentialStore;
var init_credentialStore = __esm({
  "src/account/credentialStore.js"() {
    import_node_child_process = require("node:child_process");
    import_node_crypto = __toESM(require("node:crypto"), 1);
    import_node_fs = __toESM(require("node:fs"), 1);
    import_promises = __toESM(require("node:fs/promises"), 1);
    import_node_os = __toESM(require("node:os"), 1);
    import_node_path = __toESM(require("node:path"), 1);
    DEFAULT_EXTERNAL_DIR = process.platform === "win32" ? import_node_path.default.join(process.env.LOCALAPPDATA || import_node_path.default.join(import_node_os.default.homedir(), "AppData", "Local"), "livegate-recorder") : import_node_path.default.join(process.env.XDG_CONFIG_HOME || import_node_path.default.join(import_node_os.default.homedir(), ".config"), "livegate-recorder");
    __name(runPowerShell, "runPowerShell");
    __name(dpapiProtectBase64, "dpapiProtectBase64");
    __name(dpapiUnprotectBase64, "dpapiUnprotectBase64");
    __name(applyRestrictivePermissions, "applyRestrictivePermissions");
    ExternalCredentialStore = class {
      static {
        __name(this, "ExternalCredentialStore");
      }
      constructor({
        env = process.env,
        externalDir = DEFAULT_EXTERNAL_DIR,
        disableDpapi = false
      } = {}) {
        this.env = env;
        this.externalDir = import_node_path.default.resolve(externalDir);
        this.disableDpapi = Boolean(disableDpapi);
        this._cachedKey = null;
        this._keySource = null;
      }
      getKeySource() {
        return this._keySource || "uninitialized";
      }
      /**
       * Resolves a 32-byte symmetric master key strictly from outside the repository:
       * 1. LIVEGATE_RECORDER_MASTER_KEY env var (64-hex raw key or scrypt-derived passphrase)
       * 2. LIVEGATE_RECORDER_KEY_FILE external key file
       * 3. Windows DPAPI user-scoped key at %LOCALAPPDATA%\livegate-recorder\master.key.dpapi
       *    (or ~/.config/livegate-recorder/master.key on POSIX with 0600 permissions)
       */
      async getMasterKeyMaterial() {
        if (this._cachedKey) return this._cachedKey;
        const envSecret = String(this.env.LIVEGATE_RECORDER_MASTER_KEY || "").trim();
        if (envSecret) {
          if (/^[0-9a-fA-F]{64}$/.test(envSecret)) {
            this._cachedKey = { mode: "raw", key: Buffer.from(envSecret, "hex") };
            this._keySource = "env:hex";
            return this._cachedKey;
          }
          this._cachedKey = { mode: "passphrase", passphrase: envSecret };
          this._keySource = "env:passphrase";
          return this._cachedKey;
        }
        const externalFile = String(this.env.LIVEGATE_RECORDER_KEY_FILE || "").trim();
        if (externalFile) {
          const resolved = import_node_path.default.resolve(externalFile);
          const raw = (await import_promises.default.readFile(resolved, "utf8")).trim();
          if (/^[0-9a-fA-F]{64}$/.test(raw)) {
            this._cachedKey = { mode: "raw", key: Buffer.from(raw, "hex") };
            this._keySource = "file:hex";
            return this._cachedKey;
          }
          this._cachedKey = { mode: "passphrase", passphrase: raw };
          this._keySource = "file:passphrase";
          return this._cachedKey;
        }
        await import_promises.default.mkdir(this.externalDir, { recursive: true });
        if (process.platform === "win32" && !this.disableDpapi) {
          const dpapiPath = import_node_path.default.join(this.externalDir, "master.key.dpapi");
          try {
            if (import_node_fs.default.existsSync(dpapiPath)) {
              const protectedB642 = await import_promises.default.readFile(dpapiPath, "utf8");
              const rawKey = dpapiUnprotectBase64(protectedB642);
              if (rawKey.length === 32) {
                this._cachedKey = { mode: "raw", key: rawKey };
                this._keySource = "win32:dpapi";
                return this._cachedKey;
              }
            }
            const newKey = import_node_crypto.default.randomBytes(32);
            const protectedB64 = dpapiProtectBase64(newKey);
            const tmpPath2 = `${dpapiPath}.${process.pid}.tmp`;
            await import_promises.default.writeFile(tmpPath2, `${protectedB64}
`, "utf8");
            await import_promises.default.rename(tmpPath2, dpapiPath);
            await applyRestrictivePermissions(dpapiPath);
            this._cachedKey = { mode: "raw", key: newKey };
            this._keySource = "win32:dpapi";
            return this._cachedKey;
          } catch {
          }
        }
        const fallbackKeyPath = import_node_path.default.join(this.externalDir, "master.key");
        if (import_node_fs.default.existsSync(fallbackKeyPath)) {
          const hex = (await import_promises.default.readFile(fallbackKeyPath, "utf8")).trim();
          if (/^[0-9a-fA-F]{64}$/.test(hex)) {
            this._cachedKey = { mode: "raw", key: Buffer.from(hex, "hex") };
            this._keySource = "external:user-file";
            return this._cachedKey;
          }
        }
        const generated = import_node_crypto.default.randomBytes(32);
        const tmpPath = `${fallbackKeyPath}.${process.pid}.tmp`;
        await import_promises.default.writeFile(tmpPath, `${generated.toString("hex")}
`, { encoding: "utf8", mode: 384 });
        await import_promises.default.rename(tmpPath, fallbackKeyPath);
        await applyRestrictivePermissions(fallbackKeyPath);
        this._cachedKey = { mode: "raw", key: generated };
        this._keySource = "external:user-file";
        return this._cachedKey;
      }
      async deriveEncryptionKey(saltBuffer) {
        const material = await this.getMasterKeyMaterial();
        if (material.mode === "raw") {
          return Buffer.from(
            import_node_crypto.default.hkdfSync("sha256", material.key, saltBuffer, Buffer.from("livegate-recorder-cookie-v1"), 32)
          );
        }
        return import_node_crypto.default.scryptSync(material.passphrase, saltBuffer, 32, { N: 16384, r: 8, p: 1 });
      }
    };
  }
});

// src/account/cookieManager.js
function sanitizeScopeId(scopeId) {
  const clean = String(scopeId || "").trim().replace(/[^a-zA-Z0-9_-]+/g, "");
  if (!clean) throw new Error("Invalid credential scope ID.");
  return clean;
}
var import_node_crypto2, import_node_fs2, import_promises2, import_node_path2, SCHEMA_VERSION, ALGORITHM, IV_LENGTH, SALT_LENGTH, CookieManager;
var init_cookieManager = __esm({
  "src/account/cookieManager.js"() {
    import_node_crypto2 = __toESM(require("node:crypto"), 1);
    import_node_fs2 = __toESM(require("node:fs"), 1);
    import_promises2 = __toESM(require("node:fs/promises"), 1);
    import_node_path2 = __toESM(require("node:path"), 1);
    init_credentialStore();
    SCHEMA_VERSION = 1;
    ALGORITHM = "aes-256-gcm";
    IV_LENGTH = 12;
    SALT_LENGTH = 32;
    __name(sanitizeScopeId, "sanitizeScopeId");
    CookieManager = class {
      static {
        __name(this, "CookieManager");
      }
      constructor({ cookiesDir, credentialStore = null } = {}) {
        if (!cookiesDir) throw new Error("CookieManager requires cookiesDir.");
        this.cookiesDir = import_node_path2.default.resolve(cookiesDir);
        this.credentialStore = credentialStore || new ExternalCredentialStore();
      }
      async ensureStorageDir() {
        await import_promises2.default.mkdir(this.cookiesDir, { recursive: true });
      }
      getFilePath(scopeId) {
        const safeId = sanitizeScopeId(scopeId);
        return import_node_path2.default.join(this.cookiesDir, `${safeId}.enc`);
      }
      async hasSecret(scopeId) {
        try {
          return import_node_fs2.default.existsSync(this.getFilePath(scopeId));
        } catch {
          return false;
        }
      }
      async saveSecret(scopeId, payloadObject) {
        await this.ensureStorageDir();
        const safeId = sanitizeScopeId(scopeId);
        const filePath = this.getFilePath(safeId);
        const salt = import_node_crypto2.default.randomBytes(SALT_LENGTH);
        const iv = import_node_crypto2.default.randomBytes(IV_LENGTH);
        const key = await this.credentialStore.deriveEncryptionKey(salt);
        const aad = Buffer.from(`livegate-recorder:v${SCHEMA_VERSION}:${safeId}`, "utf8");
        const plaintext = Buffer.from(
          JSON.stringify({
            ...payloadObject,
            updatedAt: (/* @__PURE__ */ new Date()).toISOString()
          }),
          "utf8"
        );
        const cipher = import_node_crypto2.default.createCipheriv(ALGORITHM, key, iv, { authTagLength: 16 });
        cipher.setAAD(aad);
        const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
        const authTag = cipher.getAuthTag();
        plaintext.fill(0);
        key.fill(0);
        const envelope = {
          v: SCHEMA_VERSION,
          alg: ALGORITHM,
          scope: safeId,
          salt: salt.toString("base64"),
          iv: iv.toString("base64"),
          tag: authTag.toString("base64"),
          ciphertext: ciphertext.toString("base64")
        };
        const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
        await import_promises2.default.writeFile(tmpPath, `${JSON.stringify(envelope)}
`, { encoding: "utf8", mode: 384 });
        await import_promises2.default.rename(tmpPath, filePath);
        await applyRestrictivePermissions(filePath);
        return true;
      }
      async loadSecret(scopeId) {
        const safeId = sanitizeScopeId(scopeId);
        const filePath = this.getFilePath(safeId);
        if (!import_node_fs2.default.existsSync(filePath)) return null;
        let envelope;
        try {
          envelope = JSON.parse(await import_promises2.default.readFile(filePath, "utf8"));
        } catch {
          throw new Error(`Encrypted credential file for "${safeId}" is corrupted.`);
        }
        if (!envelope || envelope.v !== SCHEMA_VERSION || envelope.alg !== ALGORITHM || !envelope.salt || !envelope.iv || !envelope.tag || !envelope.ciphertext) {
          throw new Error(`Encrypted credential file for "${safeId}" has an unsupported format.`);
        }
        const salt = Buffer.from(envelope.salt, "base64");
        const iv = Buffer.from(envelope.iv, "base64");
        const tag = Buffer.from(envelope.tag, "base64");
        const ciphertext = Buffer.from(envelope.ciphertext, "base64");
        const aad = Buffer.from(`livegate-recorder:v${SCHEMA_VERSION}:${safeId}`, "utf8");
        const key = await this.credentialStore.deriveEncryptionKey(salt);
        try {
          const decipher = import_node_crypto2.default.createDecipheriv(ALGORITHM, key, iv, { authTagLength: 16 });
          decipher.setAAD(aad);
          decipher.setAuthTag(tag);
          const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
          const parsed = JSON.parse(plaintext.toString("utf8"));
          plaintext.fill(0);
          return parsed;
        } catch {
          throw new Error(
            `Failed to decrypt credentials for "${safeId}" (authentication tag mismatch or wrong master key).`
          );
        } finally {
          key.fill(0);
        }
      }
      async deleteSecret(scopeId) {
        const filePath = this.getFilePath(scopeId);
        if (!import_node_fs2.default.existsSync(filePath)) return false;
        try {
          const stat = await import_promises2.default.stat(filePath);
          if (stat.size > 0 && stat.size < 1024 * 1024) {
            await import_promises2.default.writeFile(filePath, import_node_crypto2.default.randomBytes(stat.size));
          }
        } catch {
        }
        await import_promises2.default.rm(filePath, { force: true });
        return true;
      }
    };
  }
});

// src/launcher/redact.js
function redactText(input) {
  let text = String(input ?? "");
  if (!text) return text;
  text = text.replace(SECRET_VALUE_PATTERNS[0], "$1[REDACTED]");
  text = text.replace(SECRET_VALUE_PATTERNS[1], "[REDACTED_GH_TOKEN]");
  text = text.replace(SECRET_VALUE_PATTERNS[2], "[REDACTED_GH_PAT]");
  text = text.replace(SECRET_VALUE_PATTERNS[3], "$1[REDACTED]");
  text = text.replace(SECRET_VALUE_PATTERNS[4], "[REDACTED_PRIVATE_KEY]");
  return text;
}
function redactObject(value, depth = 0) {
  if (depth > 6 || value === null || value === void 0) return value;
  if (typeof value === "string") return redactText(value);
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => redactObject(item, depth + 1));
  const out = {};
  for (const [key, val] of Object.entries(value)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      out[key] = "[REDACTED]";
    } else {
      out[key] = redactObject(val, depth + 1);
    }
  }
  return out;
}
function sanitizeError(err, includeStack = false) {
  if (!err) return "Unknown error";
  const msg = redactText(err instanceof Error ? err.message : String(err));
  if (includeStack && err instanceof Error && err.stack) {
    return `${msg}
${redactText(err.stack)}`;
  }
  return msg;
}
var SENSITIVE_KEY_PATTERN, SECRET_VALUE_PATTERNS;
var init_redact = __esm({
  "src/launcher/redact.js"() {
    SENSITIVE_KEY_PATTERN = /(token|cookie|authorization|secret|password|passwd|master[_-]?key|private[_-]?key|api[_-]?key|sig|session)/i;
    SECRET_VALUE_PATTERNS = [
      /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
      /(gh[pousr]_[A-Za-z0-9_]{12,})/g,
      /(github_pat_[A-Za-z0-9_]{16,})/g,
      /((?:token|cookie|authorization|master_key|secret)\s*[:=]\s*["']?)([^\s"',;}{]{6,})/gi,
      /(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)/g
    ];
    __name(redactText, "redactText");
    __name(redactObject, "redactObject");
    __name(sanitizeError, "sanitizeError");
  }
});

// src/launcher/cli.js
function c(color, text) {
  return `${color}${text}${ANSI.reset}`;
}
function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}
function formatClock(date = /* @__PURE__ */ new Date()) {
  const pad = /* @__PURE__ */ __name((n) => String(n).padStart(2, "0"), "pad");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}
function formatPlatformLabel() {
  const map = { win32: "Windows", darwin: "macOS", linux: "Linux" };
  const name = map[process.platform] || process.platform;
  return `${name} ${import_node_os2.default.arch()}`;
}
var import_node_os2, USE_COLOR, ANSI, LINE, INDENT, LABEL_WIDTH, TerminalUI;
var init_cli = __esm({
  "src/launcher/cli.js"() {
    import_node_os2 = __toESM(require("node:os"), 1);
    init_redact();
    USE_COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
    ANSI = USE_COLOR ? {
      reset: "\x1B[0m",
      bold: "\x1B[1m",
      dim: "\x1B[2m",
      white: "\x1B[97m",
      gray: "\x1B[90m",
      green: "\x1B[32m",
      yellow: "\x1B[33m",
      red: "\x1B[31m",
      cyan: "\x1B[36m"
    } : {
      reset: "",
      bold: "",
      dim: "",
      white: "",
      gray: "",
      green: "",
      yellow: "",
      red: "",
      cyan: ""
    };
    LINE = "\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501\u2501";
    INDENT = "  ";
    LABEL_WIDTH = 14;
    __name(c, "c");
    __name(formatBytes, "formatBytes");
    __name(formatClock, "formatClock");
    __name(formatPlatformLabel, "formatPlatformLabel");
    TerminalUI = class {
      static {
        __name(this, "TerminalUI");
      }
      constructor({ stream = process.stdout } = {}) {
        this.stream = stream;
        this.isTTY = Boolean(stream.isTTY);
        this.progressActive = false;
        this.progressLines = 0;
        this.lastProgressPrintAt = 0;
      }
      write(text) {
        this.stream.write(text);
      }
      writeln(line = "") {
        this.stream.write(`${line}
`);
      }
      separator() {
        this.writeln(`${INDENT}${c(ANSI.gray, LINE)}`);
      }
      kv(label, value, valueColor = ANSI.white) {
        const padded = String(label).padEnd(LABEL_WIDTH, " ");
        this.writeln(`${INDENT}${c(ANSI.gray, padded)}${c(valueColor, redactText(value))}`);
      }
      section(title) {
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, title)}`);
        this.writeln("");
      }
      renderHeader({ launcherVersion = "1.0.0", channel = "Stable" } = {}) {
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, "LIVEGATE RECORDER")}`);
        this.separator();
        this.writeln("");
        this.kv("Launcher", `v${String(launcherVersion).replace(/^v/, "")}`);
        this.kv("Platform", formatPlatformLabel());
        this.kv("Runtime", `Node.js ${process.version.split(".")[0]}`);
        this.kv("Channel", channel);
      }
      stepOk(message) {
        this.endProgress();
        this.writeln(`${INDENT}${c(ANSI.green, "\u2714")} ${c(ANSI.white, redactText(message))}`);
      }
      stepWarn(message) {
        this.endProgress();
        this.writeln(`${INDENT}${c(ANSI.yellow, "\u25B2")} ${c(ANSI.yellow, redactText(message))}`);
      }
      stepFail(message) {
        this.endProgress();
        this.writeln(`${INDENT}${c(ANSI.red, "\u2716")} ${c(ANSI.red, redactText(message))}`);
      }
      renderUpdateAvailable({ installedVersion, latestVersion }) {
        this.endProgress();
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, "UPDATE AVAILABLE")}`);
        this.writeln("");
        this.kv("Installed", installedVersion ? `v${installedVersion}` : "Not installed");
        this.kv("Latest", `v${latestVersion}`, ANSI.green);
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.gray, "Downloading update...")}`);
      }
      renderDownloadProgress({ version, downloadedBytes, totalBytes, percent, bytesPerSec }) {
        const now = Date.now();
        if (!this.isTTY && now - this.lastProgressPrintAt < 500 && percent !== 100) {
          return;
        }
        this.lastProgressPrintAt = now;
        const barWidth = 18;
        let progressText;
        if (percent !== null && Number.isFinite(percent)) {
          const filled = Math.max(0, Math.min(barWidth, Math.round(percent / 100 * barWidth)));
          const bar = "\u2588".repeat(filled) + "\u2591".repeat(barWidth - filled);
          progressText = `[${bar}] ${percent}%`;
        } else {
          progressText = "[streaming...]";
        }
        const sizeText = totalBytes ? `${formatBytes(downloadedBytes)} / ${formatBytes(totalBytes)}` : `${formatBytes(downloadedBytes)}`;
        const speedText = `${formatBytes(bytesPerSec)}/s`;
        if (this.isTTY) {
          if (this.progressActive && this.progressLines > 0) {
            this.write(`\x1B[${this.progressLines}A\x1B[0J`);
          }
          const lines = [
            "",
            `${INDENT}${c(ANSI.bold + ANSI.white, "DOWNLOADING RECORDER CORE")}`,
            "",
            `${INDENT}${c(ANSI.gray, "Version".padEnd(LABEL_WIDTH))}${c(ANSI.white, `v${version}`)}`,
            `${INDENT}${c(ANSI.gray, "Progress".padEnd(LABEL_WIDTH))}${c(ANSI.white, progressText)}`,
            `${INDENT}${c(ANSI.gray, "Downloaded".padEnd(LABEL_WIDTH))}${c(ANSI.white, sizeText)}`,
            `${INDENT}${c(ANSI.gray, "Speed".padEnd(LABEL_WIDTH))}${c(ANSI.white, speedText)}`,
            "",
            `${INDENT}${c(ANSI.gray, "Please wait...")}`
          ];
          this.write(`${lines.join("\n")}
`);
          this.progressActive = true;
          this.progressLines = lines.length;
        } else {
          this.writeln(`${INDENT}Downloading v${version} ${progressText} (${sizeText}, ${speedText})`);
        }
      }
      endProgress() {
        if (this.progressActive) {
          this.progressActive = false;
          this.progressLines = 0;
          this.writeln("");
        }
      }
      renderUpdateError({ reason, hasFallback, retrySeconds = null }) {
        this.endProgress();
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.red, "\u2716")} ${c(ANSI.bold + ANSI.red, "UPDATE FAILED")}`);
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.white, "Unable to download the latest release.")}`);
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.gray, "Reason:")} ${c(ANSI.yellow, redactText(reason))}`);
        if (hasFallback) {
          this.writeln("");
          this.writeln(`${INDENT}${c(ANSI.gray, "The previous verified version is still available.")}`);
        }
        if (retrySeconds !== null) {
          this.writeln("");
          this.writeln(`${INDENT}${c(ANSI.gray, `Retrying in ${retrySeconds} seconds...`)}`);
        }
        this.writeln("");
      }
      renderReady({ version, dashboardUrl, updatesMode = "Automatic" }) {
        this.endProgress();
        this.writeln("");
        this.separator();
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, "RECORDER READY")}`);
        this.writeln("");
        this.kv("Version", `v${String(version).replace(/^v/, "")}`);
        this.kv("Dashboard", dashboardUrl, ANSI.cyan);
        this.kv("Status", "Running", ANSI.green);
        this.kv("Updates", updatesMode);
        this.writeln("");
        this.separator();
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.gray, "Waiting for recording commands...")}`);
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.gray, "Press Ctrl+C to stop the application.")}`);
        this.writeln("");
      }
      renderRuntimeHeader() {
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, "RECORDER RUNNING")}`);
        this.separator();
        this.writeln("");
      }
      log(level, message, ts = null) {
        const normalized = String(level || "INFO").toUpperCase();
        const clock = formatClock(ts ? new Date(ts) : /* @__PURE__ */ new Date());
        let badgeColor = ANSI.gray;
        if (normalized === "SUCCESS") badgeColor = ANSI.green;
        else if (normalized === "WARN") badgeColor = ANSI.yellow;
        else if (normalized === "ERROR") badgeColor = ANSI.red;
        else if (normalized === "INFO") badgeColor = ANSI.white;
        const tag = normalized.padEnd(7, " ");
        this.writeln(
          `${INDENT}${c(ANSI.gray, `[${clock}]`)} ${c(badgeColor, tag)} ${c(ANSI.white, redactText(message))}`
        );
      }
      renderShutdownStart() {
        this.endProgress();
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, "SHUTTING DOWN")}`);
        this.writeln("");
      }
      renderShutdownComplete() {
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.bold + ANSI.white, "RECORDER STOPPED")}`);
        this.writeln("");
        this.writeln(`${INDENT}${c(ANSI.gray, "Goodbye.")}`);
        this.writeln("");
      }
    };
  }
});

// src/launcher/diagnosticLog.js
function dateStamp(date = /* @__PURE__ */ new Date()) {
  const pad = /* @__PURE__ */ __name((n) => String(n).padStart(2, "0"), "pad");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}
var import_node_fs3, import_node_path3, DiagnosticLogger;
var init_diagnosticLog = __esm({
  "src/launcher/diagnosticLog.js"() {
    import_node_fs3 = __toESM(require("node:fs"), 1);
    import_node_path3 = __toESM(require("node:path"), 1);
    init_redact();
    __name(dateStamp, "dateStamp");
    DiagnosticLogger = class {
      static {
        __name(this, "DiagnosticLogger");
      }
      constructor(logDir, { debug = false } = {}) {
        this.logDir = import_node_path3.default.resolve(logDir);
        this.debugEnabled = Boolean(debug);
        try {
          import_node_fs3.default.mkdirSync(this.logDir, { recursive: true });
        } catch {
        }
      }
      getLogFilePath(date = /* @__PURE__ */ new Date()) {
        return import_node_path3.default.join(this.logDir, `recorder-${dateStamp(date)}.log`);
      }
      write(level, message, meta = void 0) {
        const normalizedLevel = String(level || "INFO").toUpperCase();
        if (normalizedLevel === "DEBUG" && !this.debugEnabled) return;
        const entry = {
          ts: (/* @__PURE__ */ new Date()).toISOString(),
          level: normalizedLevel,
          message: redactText(message),
          ...meta !== void 0 ? { meta: redactObject(meta) } : {}
        };
        try {
          import_node_fs3.default.appendFileSync(this.getLogFilePath(), `${JSON.stringify(entry)}
`, "utf8");
        } catch {
        }
      }
      info(message, meta) {
        this.write("INFO", message, meta);
      }
      success(message, meta) {
        this.write("SUCCESS", message, meta);
      }
      warn(message, meta) {
        this.write("WARN", message, meta);
      }
      error(message, meta) {
        this.write("ERROR", message, meta);
      }
      debug(message, meta) {
        this.write("DEBUG", message, meta);
      }
    };
  }
});

// src/launcher/github.js
function isRetryableError(err, statusCode = 0) {
  if (statusCode === 429 || statusCode >= 500) return true;
  const code = err?.code || "";
  if (["ETIMEDOUT", "ECONNRESET", "ECONNREFUSED", "EAI_AGAIN", "ENOTFOUND", "EPIPE"].includes(code)) {
    return true;
  }
  return /timeout|timed out|socket hang up|network/i.test(String(err?.message || ""));
}
function buildAuthHeaders(token, accept = "application/vnd.github+json") {
  const headers = {
    "User-Agent": DEFAULT_USER_AGENT,
    Accept: accept,
    "X-GitHub-Api-Version": "2022-11-28"
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}
function requestRaw(urlStr, { headers = {}, timeoutMs = 15e3, maxRedirects = 5, stripAuthOnRedirect = true } = {}) {
  return new Promise((resolve, reject) => {
    const visit = /* @__PURE__ */ __name((currentUrl, currentHeaders, redirectsLeft) => {
      let parsed;
      try {
        parsed = new URL(currentUrl);
      } catch {
        reject(new Error(`Invalid URL: ${redactText(currentUrl)}`));
        return;
      }
      const mod = parsed.protocol === "http:" ? import_node_http.default : import_node_https.default;
      const req = mod.request(
        parsed,
        { method: "GET", headers: currentHeaders, timeout: timeoutMs },
        (res) => {
          const status = res.statusCode || 0;
          const loc = res.headers.location;
          if ([301, 302, 303, 307, 308].includes(status) && loc) {
            res.resume();
            if (redirectsLeft <= 0) {
              reject(new Error("Too many HTTP redirects while downloading from GitHub."));
              return;
            }
            const nextUrl = new URL(loc, parsed).toString();
            const nextHeaders = { ...currentHeaders };
            if (stripAuthOnRedirect) {
              const nextHost = new URL(nextUrl).hostname;
              if (nextHost !== parsed.hostname) {
                delete nextHeaders.Authorization;
                delete nextHeaders.authorization;
              }
            }
            visit(nextUrl, nextHeaders, redirectsLeft - 1);
            return;
          }
          resolve({ status, headers: res.headers, stream: res });
        }
      );
      req.on("timeout", () => {
        const err = new Error("GitHub connection timeout.");
        err.code = "ETIMEDOUT";
        req.destroy(err);
      });
      req.on("error", (err) => {
        const clean = new Error(redactText(err.message || "GitHub network error"));
        clean.code = err.code;
        reject(clean);
      });
      req.end();
    }, "visit");
    visit(urlStr, headers, maxRedirects);
  });
}
async function readStreamToBuffer(stream, maxBytes = 2 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      stream.destroy();
      throw new Error("Response exceeded maximum allowed metadata size.");
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}
var import_node_fs4, import_promises3, import_node_http, import_node_https, import_node_path4, DEFAULT_USER_AGENT, GitHubReleaseClient;
var init_github = __esm({
  "src/launcher/github.js"() {
    import_node_fs4 = __toESM(require("node:fs"), 1);
    import_promises3 = __toESM(require("node:fs/promises"), 1);
    import_node_http = __toESM(require("node:http"), 1);
    import_node_https = __toESM(require("node:https"), 1);
    import_node_path4 = __toESM(require("node:path"), 1);
    init_redact();
    DEFAULT_USER_AGENT = "LiveGate-Recorder-Launcher/1.0";
    __name(isRetryableError, "isRetryableError");
    __name(buildAuthHeaders, "buildAuthHeaders");
    __name(requestRaw, "requestRaw");
    __name(readStreamToBuffer, "readStreamToBuffer");
    GitHubReleaseClient = class {
      static {
        __name(this, "GitHubReleaseClient");
      }
      constructor({
        owner,
        repo,
        token = "",
        apiBaseUrl = "https://api.github.com",
        includePrereleases = false,
        timeoutMs = 15e3
      } = {}) {
        this.owner = String(owner || "").trim();
        this.repo = String(repo || "").trim();
        this.token = String(token || "").trim();
        this.apiBaseUrl = String(apiBaseUrl || "https://api.github.com").replace(/\/+$/, "");
        this.includePrereleases = Boolean(includePrereleases);
        this.timeoutMs = Math.max(3e3, Number(timeoutMs) || 15e3);
      }
      isConfigured() {
        return Boolean(this.owner && this.repo);
      }
      async fetchLatestRelease() {
        if (!this.isConfigured()) {
          const err = new Error("GitHub repository owner/repo is not configured in launcher.config.json.");
          err.retryable = false;
          throw err;
        }
        const endpoint = this.includePrereleases ? `${this.apiBaseUrl}/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/releases?per_page=10` : `${this.apiBaseUrl}/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/releases/latest`;
        const { status, stream } = await requestRaw(endpoint, {
          headers: buildAuthHeaders(this.token, "application/vnd.github+json"),
          timeoutMs: this.timeoutMs
        });
        const bodyBuf = await readStreamToBuffer(stream);
        if (status === 401) {
          const err = new Error("GitHub authentication failed (HTTP 401). Check your GitHub token.");
          err.statusCode = 401;
          err.retryable = false;
          throw err;
        }
        if (status === 403) {
          const err = new Error("GitHub access denied or rate limited (HTTP 403).");
          err.statusCode = 403;
          err.retryable = false;
          throw err;
        }
        if (status === 404) {
          const err = new Error(
            `No published release found for ${this.owner}/${this.repo} (HTTP 404). For private repos, verify token permissions.`
          );
          err.statusCode = 404;
          err.retryable = false;
          throw err;
        }
        if (status < 200 || status >= 300) {
          const err = new Error(`GitHub API returned HTTP ${status}.`);
          err.statusCode = status;
          err.retryable = isRetryableError(null, status);
          throw err;
        }
        let parsed;
        try {
          parsed = JSON.parse(bodyBuf.toString("utf8"));
        } catch {
          const err = new Error("Invalid JSON received from GitHub Releases API.");
          err.retryable = false;
          throw err;
        }
        let release = parsed;
        if (Array.isArray(parsed)) {
          release = parsed.find((r) => r && !r.draft && (this.includePrereleases || !r.prerelease));
        }
        if (!release || release.draft) {
          const err = new Error("No approved published release available.");
          err.retryable = false;
          throw err;
        }
        return {
          id: release.id,
          tagName: String(release.tag_name || "").trim(),
          name: String(release.name || release.tag_name || "").trim(),
          publishedAt: release.published_at || null,
          prerelease: Boolean(release.prerelease),
          assets: Array.isArray(release.assets) ? release.assets.map((a) => ({
            id: a.id,
            name: String(a.name || ""),
            size: Number(a.size || 0),
            apiUrl: String(a.url || ""),
            downloadUrl: String(a.browser_download_url || "")
          })) : []
        };
      }
      getAssetDownloadTarget(asset) {
        if (this.token && asset.apiUrl) {
          return {
            url: asset.apiUrl,
            headers: buildAuthHeaders(this.token, "application/octet-stream")
          };
        }
        return {
          url: asset.downloadUrl || asset.apiUrl,
          headers: buildAuthHeaders(this.token, "application/octet-stream")
        };
      }
      async downloadAssetToBuffer(asset, maxBytes = 2 * 1024 * 1024) {
        const target = this.getAssetDownloadTarget(asset);
        const { status, stream } = await requestRaw(target.url, {
          headers: target.headers,
          timeoutMs: this.timeoutMs,
          stripAuthOnRedirect: true
        });
        if (status < 200 || status >= 300) {
          stream.resume();
          const err = new Error(`Failed to download ${asset.name} (HTTP ${status}).`);
          err.statusCode = status;
          err.retryable = isRetryableError(null, status);
          throw err;
        }
        return readStreamToBuffer(stream, maxBytes);
      }
      async downloadAssetToFile(asset, destFilePath, { onProgress = null } = {}) {
        const target = this.getAssetDownloadTarget(asset);
        const { status, headers, stream } = await requestRaw(target.url, {
          headers: target.headers,
          timeoutMs: Math.max(this.timeoutMs, 3e4),
          stripAuthOnRedirect: true
        });
        if (status < 200 || status >= 300) {
          stream.resume();
          const err = new Error(`Failed to download ${asset.name} (HTTP ${status}).`);
          err.statusCode = status;
          err.retryable = isRetryableError(null, status);
          throw err;
        }
        const headerLen = Number(headers["content-length"] || 0);
        const totalBytes = headerLen > 0 ? headerLen : Number(asset.size || 0) || null;
        await import_promises3.default.mkdir(import_node_path4.default.dirname(import_node_path4.default.resolve(destFilePath)), { recursive: true });
        const tempPath = `${destFilePath}.part`;
        const fileStream = import_node_fs4.default.createWriteStream(tempPath);
        let downloadedBytes = 0;
        const startedAt = Date.now();
        let lastEmitAt = 0;
        const emitProgress = /* @__PURE__ */ __name((force = false) => {
          if (typeof onProgress !== "function") return;
          const now = Date.now();
          if (!force && now - lastEmitAt < 80) return;
          lastEmitAt = now;
          const elapsedSec = Math.max(0.05, (now - startedAt) / 1e3);
          const bytesPerSec = downloadedBytes / elapsedSec;
          const percent = totalBytes ? Math.min(100, Math.round(downloadedBytes / totalBytes * 100)) : null;
          onProgress({
            downloadedBytes,
            totalBytes,
            percent,
            bytesPerSec
          });
        }, "emitProgress");
        try {
          await new Promise((resolve, reject) => {
            stream.on("data", (chunk) => {
              downloadedBytes += chunk.length;
              emitProgress(false);
            });
            stream.on("error", reject);
            fileStream.on("error", reject);
            fileStream.on("finish", resolve);
            stream.pipe(fileStream);
          });
          emitProgress(true);
          await import_promises3.default.rename(tempPath, destFilePath);
          return { downloadedBytes, totalBytes: totalBytes || downloadedBytes };
        } catch (err) {
          await import_promises3.default.rm(tempPath, { force: true }).catch(() => {
          });
          const clean = new Error(redactText(err?.message || "Download interrupted"));
          clean.code = err?.code;
          clean.retryable = isRetryableError(err, 0);
          throw clean;
        }
      }
    };
  }
});

// src/launcher/tar.js
function readString(buf, offset, length) {
  let end = offset;
  const max = offset + length;
  while (end < max && buf[end] !== 0) end += 1;
  return buf.subarray(offset, end).toString("utf8");
}
function readOctal(buf, offset, length) {
  const raw = readString(buf, offset, length).trim();
  if (!raw) return 0;
  const parsed = parseInt(raw, 8);
  return Number.isFinite(parsed) ? parsed : 0;
}
function computeHeaderChecksum(header) {
  let sum = 0;
  for (let i = 0; i < BLOCK_SIZE; i += 1) {
    sum += i >= 148 && i < 156 ? 32 : header[i];
  }
  return sum;
}
function isSafeRelativeArchivePath(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return false;
  const normalized = rawPath.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[A-Za-z]:/.test(normalized)) return false;
  if (normalized.includes("\0")) return false;
  const parts = normalized.split("/");
  for (const part of parts) {
    if (part === "..") return false;
  }
  return true;
}
async function extractTarGzSafely(tarGzPath, destDir) {
  const resolvedDest = import_node_path5.default.resolve(destDir);
  await import_promises4.default.mkdir(resolvedDest, { recursive: true });
  const compressed = await import_promises4.default.readFile(tarGzPath);
  const tarBuffer = import_node_zlib.default.gunzipSync(compressed, { maxOutputLength: MAX_EXTRACTED_BYTES });
  let offset = 0;
  let extractedFiles = 0;
  let totalBytes = 0;
  const extractedRelPaths = [];
  while (offset + BLOCK_SIZE <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + BLOCK_SIZE);
    offset += BLOCK_SIZE;
    const isZeroBlock = header.every((b) => b === 0);
    if (isZeroBlock) break;
    const expectedChecksum = readOctal(header, 148, 8);
    const actualChecksum = computeHeaderChecksum(header);
    if (expectedChecksum !== actualChecksum) {
      throw new Error("Corrupted tar header checksum.");
    }
    const name = readString(header, 0, 100);
    const prefix = readString(header, 345, 155);
    const fullRel = prefix ? `${prefix}/${name}` : name;
    const size = readOctal(header, 124, 12);
    const typeFlag = String.fromCharCode(header[156] || 48);
    if (typeFlag !== "0" && typeFlag !== "\0" && typeFlag !== "5") {
      throw new Error(`Rejected unsupported tar entry type "${typeFlag}" for ${fullRel}`);
    }
    if (!isSafeRelativeArchivePath(fullRel)) {
      throw new Error(`Rejected unsafe archive path: ${fullRel}`);
    }
    const targetPath = import_node_path5.default.resolve(resolvedDest, fullRel);
    if (targetPath !== resolvedDest && !targetPath.startsWith(`${resolvedDest}${import_node_path5.default.sep}`)) {
      throw new Error(`Archive path escapes target directory: ${fullRel}`);
    }
    const dataStart = offset;
    const dataEnd = offset + size;
    if (dataEnd > tarBuffer.length) {
      throw new Error(`Truncated tar entry: ${fullRel}`);
    }
    const paddedSize = Math.ceil(size / BLOCK_SIZE) * BLOCK_SIZE;
    offset += paddedSize;
    if (typeFlag === "5") {
      await import_promises4.default.mkdir(targetPath, { recursive: true });
      continue;
    }
    extractedFiles += 1;
    totalBytes += size;
    if (extractedFiles > MAX_ARCHIVE_FILES) {
      throw new Error("Archive exceeds maximum allowed file count.");
    }
    if (totalBytes > MAX_EXTRACTED_BYTES) {
      throw new Error("Archive exceeds maximum allowed extracted size.");
    }
    await import_promises4.default.mkdir(import_node_path5.default.dirname(targetPath), { recursive: true });
    await import_promises4.default.writeFile(targetPath, tarBuffer.subarray(dataStart, dataEnd));
    extractedRelPaths.push(fullRel.replace(/\\/g, "/"));
  }
  return { files: extractedRelPaths, totalBytes };
}
var import_promises4, import_node_path5, import_node_zlib, BLOCK_SIZE, MAX_ARCHIVE_FILES, MAX_EXTRACTED_BYTES;
var init_tar = __esm({
  "src/launcher/tar.js"() {
    import_promises4 = __toESM(require("node:fs/promises"), 1);
    import_node_path5 = __toESM(require("node:path"), 1);
    import_node_zlib = __toESM(require("node:zlib"), 1);
    BLOCK_SIZE = 512;
    MAX_ARCHIVE_FILES = 500;
    MAX_EXTRACTED_BYTES = 128 * 1024 * 1024;
    __name(readString, "readString");
    __name(readOctal, "readOctal");
    __name(computeHeaderChecksum, "computeHeaderChecksum");
    __name(isSafeRelativeArchivePath, "isSafeRelativeArchivePath");
    __name(extractTarGzSafely, "extractTarGzSafely");
  }
});

// src/launcher/integrity.js
function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = import_node_crypto3.default.createHash("sha256");
    const stream = import_node_fs5.default.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}
function timingSafeHexEqual(expectedHex, actualHex) {
  const a = Buffer.from(String(expectedHex || "").trim().toLowerCase(), "utf8");
  const b = Buffer.from(String(actualHex || "").trim().toLowerCase(), "utf8");
  if (a.length === 0 || a.length !== b.length) return false;
  return import_node_crypto3.default.timingSafeEqual(a, b);
}
function verifyEd25519Signature(payloadBuffer, signatureBase64OrBuffer, publicKeyPem) {
  if (!publicKeyPem || !String(publicKeyPem).includes("BEGIN PUBLIC KEY")) {
    return { ok: false, reason: "Missing or invalid pinned Ed25519 public key." };
  }
  try {
    let sigBuf;
    if (Buffer.isBuffer(signatureBase64OrBuffer) && signatureBase64OrBuffer.length === 64) {
      sigBuf = signatureBase64OrBuffer;
    } else {
      const text = Buffer.isBuffer(signatureBase64OrBuffer) ? signatureBase64OrBuffer.toString("utf8").trim() : String(signatureBase64OrBuffer || "").trim();
      sigBuf = Buffer.from(text, "base64");
    }
    if (sigBuf.length !== 64) {
      return { ok: false, reason: "Invalid Ed25519 signature length." };
    }
    const valid = import_node_crypto3.default.verify(null, payloadBuffer, publicKeyPem, sigBuf);
    return valid ? { ok: true } : { ok: false, reason: "Release signature verification failed (Ed25519 mismatch)." };
  } catch (err) {
    return { ok: false, reason: `Signature verification error: ${err.message}` };
  }
}
function validateReleaseManifestSchema(manifest) {
  if (!manifest || typeof manifest !== "object") {
    return { ok: false, reason: "Release manifest is not a valid JSON object." };
  }
  if (!manifest.version || typeof manifest.version !== "string") {
    return { ok: false, reason: "Release manifest missing version." };
  }
  if (!manifest.entry || typeof manifest.entry !== "string") {
    return { ok: false, reason: "Release manifest missing entry point." };
  }
  if (!manifest.archive || !manifest.archive.name || !manifest.archive.sha256) {
    return { ok: false, reason: "Release manifest missing archive metadata or SHA-256." };
  }
  if (!manifest.files || typeof manifest.files !== "object" || Object.keys(manifest.files).length === 0) {
    return { ok: false, reason: "Release manifest missing per-file SHA-256 inventory." };
  }
  if (!manifest.files[manifest.entry]) {
    return { ok: false, reason: "Release manifest entry point not listed in file inventory." };
  }
  return { ok: true };
}
async function verifyArchiveIntegrity(archivePath, expectedSha256, expectedSize = null) {
  const stat = await import_promises5.default.stat(archivePath).catch(() => null);
  if (!stat || !stat.isFile()) {
    return { ok: false, reason: "Downloaded archive file is missing." };
  }
  if (Number.isFinite(expectedSize) && expectedSize > 0 && stat.size !== expectedSize) {
    return {
      ok: false,
      reason: `Archive size mismatch (expected ${expectedSize} bytes, got ${stat.size} bytes).`
    };
  }
  const actualHash = await sha256File(archivePath);
  if (!timingSafeHexEqual(expectedSha256, actualHash)) {
    return { ok: false, reason: "Archive SHA-256 checksum mismatch." };
  }
  return { ok: true, sha256: actualHash, size: stat.size };
}
async function extractAndVerifyRelease(archivePath, manifest, destDir) {
  const { files: extractedFiles } = await extractTarGzSafely(archivePath, destDir);
  const extractedSet = new Set(extractedFiles);
  for (const [relPath, expectedHash] of Object.entries(manifest.files)) {
    const normalized = relPath.replace(/\\/g, "/");
    const targetPath = import_node_path6.default.resolve(destDir, normalized);
    if (!targetPath.startsWith(`${import_node_path6.default.resolve(destDir)}${import_node_path6.default.sep}`)) {
      return { ok: false, reason: `Unsafe manifest file path: ${normalized}` };
    }
    if (!extractedSet.has(normalized)) {
      return { ok: false, reason: `Expected release file missing from archive: ${normalized}` };
    }
    const actualHash = await sha256File(targetPath);
    if (!timingSafeHexEqual(expectedHash, actualHash)) {
      return { ok: false, reason: `File integrity check failed for ${normalized}.` };
    }
  }
  for (const relPath of extractedFiles) {
    if (!Object.prototype.hasOwnProperty.call(manifest.files, relPath)) {
      return { ok: false, reason: `Unexpected unverified file in release archive: ${relPath}` };
    }
  }
  return { ok: true, verifiedCount: extractedFiles.length };
}
async function verifyInstalledReleaseDirectory(releaseDir) {
  const manifestPath = import_node_path6.default.join(releaseDir, "release-manifest.json");
  if (!import_node_fs5.default.existsSync(manifestPath)) {
    return { ok: false, reason: "Installed release is missing release-manifest.json." };
  }
  let manifest;
  try {
    manifest = JSON.parse(await import_promises5.default.readFile(manifestPath, "utf8"));
  } catch {
    return { ok: false, reason: "Installed release-manifest.json is corrupted." };
  }
  const schema = validateReleaseManifestSchema(manifest);
  if (!schema.ok) return schema;
  for (const [relPath, expectedHash] of Object.entries(manifest.files)) {
    const filePath = import_node_path6.default.resolve(releaseDir, relPath);
    if (!filePath.startsWith(`${import_node_path6.default.resolve(releaseDir)}${import_node_path6.default.sep}`)) {
      return { ok: false, reason: `Unsafe path in installed manifest: ${relPath}` };
    }
    if (!import_node_fs5.default.existsSync(filePath)) {
      return { ok: false, reason: `Missing installed release file: ${relPath}` };
    }
    const actual = await sha256File(filePath);
    if (!timingSafeHexEqual(expectedHash, actual)) {
      return { ok: false, reason: `Tampered or corrupted installed file: ${relPath}` };
    }
  }
  return { ok: true, manifest, entryPath: import_node_path6.default.resolve(releaseDir, manifest.entry) };
}
var import_node_crypto3, import_node_fs5, import_promises5, import_node_path6;
var init_integrity = __esm({
  "src/launcher/integrity.js"() {
    import_node_crypto3 = __toESM(require("node:crypto"), 1);
    import_node_fs5 = __toESM(require("node:fs"), 1);
    import_promises5 = __toESM(require("node:fs/promises"), 1);
    import_node_path6 = __toESM(require("node:path"), 1);
    init_tar();
    __name(sha256File, "sha256File");
    __name(timingSafeHexEqual, "timingSafeHexEqual");
    __name(verifyEd25519Signature, "verifyEd25519Signature");
    __name(validateReleaseManifestSchema, "validateReleaseManifestSchema");
    __name(verifyArchiveIntegrity, "verifyArchiveIntegrity");
    __name(extractAndVerifyRelease, "extractAndVerifyRelease");
    __name(verifyInstalledReleaseDirectory, "verifyInstalledReleaseDirectory");
  }
});

// src/launcher/version.js
function parseSemver(input) {
  const raw = String(input || "").trim();
  const match = raw.match(SEMVER_RE);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split(".") : [],
    raw: `${match[1]}.${match[2]}.${match[3]}${match[4] ? `-${match[4]}` : ""}`
  };
}
function normalizeVersion(input) {
  const parsed = parseSemver(input);
  return parsed ? parsed.raw : null;
}
function formatVersion(input) {
  const norm = normalizeVersion(input);
  return norm ? `v${norm}` : String(input || "unknown");
}
function comparePrerelease(a, b) {
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (i >= a.length) return -1;
    if (i >= b.length) return 1;
    const partA = a[i];
    const partB = b[i];
    if (partA === partB) continue;
    const numA = /^\d+$/.test(partA);
    const numB = /^\d+$/.test(partB);
    if (numA && numB) return Number(partA) - Number(partB);
    if (numA) return -1;
    if (numB) return 1;
    return partA < partB ? -1 : 1;
  }
  return 0;
}
function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) {
    throw new Error(`Invalid semantic version comparison: "${a}" vs "${b}"`);
  }
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;
  return comparePrerelease(pa.prerelease, pb.prerelease);
}
function isNewerVersion(candidate, current) {
  if (!current) return Boolean(parseSemver(candidate));
  return compareSemver(candidate, current) > 0;
}
function satisfiesMinVersion(actual, minimum) {
  if (!minimum) return true;
  const pa = parseSemver(actual);
  const pm = parseSemver(minimum);
  if (!pa || !pm) return false;
  return compareSemver(pa.raw, pm.raw) >= 0;
}
var SEMVER_RE;
var init_version = __esm({
  "src/launcher/version.js"() {
    SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
    __name(parseSemver, "parseSemver");
    __name(normalizeVersion, "normalizeVersion");
    __name(formatVersion, "formatVersion");
    __name(comparePrerelease, "comparePrerelease");
    __name(compareSemver, "compareSemver");
    __name(isNewerVersion, "isNewerVersion");
    __name(satisfiesMinVersion, "satisfiesMinVersion");
  }
});

// src/launcher/updater.js
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
async function atomicWriteJson(filePath, data) {
  const dir = import_node_path7.default.dirname(import_node_path7.default.resolve(filePath));
  await import_promises6.default.mkdir(dir, { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  await import_promises6.default.writeFile(tmp, `${JSON.stringify(data, null, 2)}
`, "utf8");
  await import_promises6.default.rename(tmp, filePath);
}
var import_node_fs6, import_promises6, import_node_path7, ReleaseUpdater;
var init_updater = __esm({
  "src/launcher/updater.js"() {
    import_node_fs6 = __toESM(require("node:fs"), 1);
    import_promises6 = __toESM(require("node:fs/promises"), 1);
    import_node_path7 = __toESM(require("node:path"), 1);
    init_github();
    init_integrity();
    init_version();
    __name(sleep, "sleep");
    __name(atomicWriteJson, "atomicWriteJson");
    ReleaseUpdater = class {
      static {
        __name(this, "ReleaseUpdater");
      }
      constructor({
        rootDir,
        launcherConfig,
        githubToken = "",
        logger = null,
        githubClient = null
      }) {
        this.rootDir = import_node_path7.default.resolve(rootDir);
        this.config = launcherConfig;
        this.runtimeDir = import_node_path7.default.join(this.rootDir, "runtime");
        this.releasesDir = import_node_path7.default.join(this.runtimeDir, "releases");
        this.stagingDir = import_node_path7.default.join(this.runtimeDir, "staging");
        this.statePath = import_node_path7.default.join(this.runtimeDir, "state.json");
        this.logger = logger;
        const gh = launcherConfig.github || {};
        this.github = githubClient || new GitHubReleaseClient({
          owner: gh.owner,
          repo: gh.repo,
          token: githubToken,
          apiBaseUrl: gh.apiBaseUrl,
          includePrereleases: gh.includePrereleases,
          timeoutMs: gh.timeoutMs
        });
      }
      async ensureRuntimeDirs() {
        await import_promises6.default.mkdir(this.releasesDir, { recursive: true });
        await import_promises6.default.mkdir(this.stagingDir, { recursive: true });
      }
      async readState() {
        if (!import_node_fs6.default.existsSync(this.statePath)) {
          return {
            currentVersion: null,
            previousGoodVersion: null,
            lastCheckedAt: null,
            lastUpdatedAt: null,
            verifiedHealthy: false,
            failedVersions: []
          };
        }
        try {
          const parsed = JSON.parse(await import_promises6.default.readFile(this.statePath, "utf8"));
          return {
            currentVersion: parsed.currentVersion || null,
            previousGoodVersion: parsed.previousGoodVersion || null,
            lastCheckedAt: parsed.lastCheckedAt || null,
            lastUpdatedAt: parsed.lastUpdatedAt || null,
            verifiedHealthy: Boolean(parsed.verifiedHealthy),
            failedVersions: Array.isArray(parsed.failedVersions) ? parsed.failedVersions : []
          };
        } catch {
          return {
            currentVersion: null,
            previousGoodVersion: null,
            lastCheckedAt: null,
            lastUpdatedAt: null,
            verifiedHealthy: false,
            failedVersions: []
          };
        }
      }
      async saveState(state) {
        await atomicWriteJson(this.statePath, state);
      }
      getReleaseDir(version) {
        const norm = normalizeVersion(version);
        if (!norm) throw new Error(`Invalid release version: ${version}`);
        return import_node_path7.default.join(this.releasesDir, `v${norm}`);
      }
      async getInstalledRelease() {
        const state = await this.readState();
        if (!state.currentVersion) return null;
        const dir = this.getReleaseDir(state.currentVersion);
        const check = await verifyInstalledReleaseDirectory(dir);
        if (!check.ok) {
          this.logger?.warn("Active installed release failed integrity check", {
            version: state.currentVersion,
            reason: check.reason
          });
          return null;
        }
        return {
          version: state.currentVersion,
          releaseDir: dir,
          entryPath: check.entryPath,
          manifest: check.manifest,
          state
        };
      }
      async markReleaseHealthy(version) {
        const state = await this.readState();
        if (state.currentVersion === version) {
          state.verifiedHealthy = true;
          state.failedVersions = state.failedVersions.filter((v) => v !== version);
          await this.saveState(state);
        }
      }
      async rollbackToPreviousGood(failedVersion, reason = "Startup health check failed") {
        const state = await this.readState();
        const prev = state.previousGoodVersion;
        if (!state.failedVersions.includes(failedVersion)) {
          state.failedVersions.push(failedVersion);
        }
        if (!prev || prev === failedVersion) {
          state.verifiedHealthy = false;
          await this.saveState(state);
          return { ok: false, reason: "No previous verified release available for rollback." };
        }
        const prevDir = this.getReleaseDir(prev);
        const check = await verifyInstalledReleaseDirectory(prevDir);
        if (!check.ok) {
          return { ok: false, reason: `Previous release ${formatVersion(prev)} failed verification: ${check.reason}` };
        }
        state.currentVersion = prev;
        state.previousGoodVersion = null;
        state.verifiedHealthy = true;
        await this.saveState(state);
        this.logger?.warn("Rolled back recorder release", {
          failedVersion,
          restoredVersion: prev,
          reason
        });
        return {
          ok: true,
          version: prev,
          releaseDir: prevDir,
          entryPath: check.entryPath,
          manifest: check.manifest
        };
      }
      async installVerifiedArchiveFromFiles({ manifestBuffer, signatureBuffer, archivePath, hooks = {} }) {
        await this.ensureRuntimeDirs();
        const requireSignature = this.config.updates?.requireSignature !== false;
        const publicKeyPem = String(this.config.updates?.publicKeyPem || "").trim();
        if (requireSignature) {
          const sigResult = verifyEd25519Signature(manifestBuffer, signatureBuffer, publicKeyPem);
          if (!sigResult.ok) {
            throw new Error(sigResult.reason);
          }
          hooks.onSignatureVerified?.();
        }
        let manifest;
        try {
          manifest = JSON.parse(manifestBuffer.toString("utf8"));
        } catch {
          throw new Error("Release manifest JSON is malformed.");
        }
        const schema = validateReleaseManifestSchema(manifest);
        if (!schema.ok) throw new Error(schema.reason);
        const version = normalizeVersion(manifest.version);
        if (!version) throw new Error(`Invalid manifest version: ${manifest.version}`);
        const launcherVer = normalizeVersion(this.config.launcherVersion || "1.0.0");
        if (manifest.minLauncherVersion && !satisfiesMinVersion(launcherVer, manifest.minLauncherVersion)) {
          throw new Error(
            `Release ${formatVersion(version)} requires launcher >= ${formatVersion(manifest.minLauncherVersion)}.`
          );
        }
        if (manifest.minNodeVersion && !satisfiesMinVersion(process.versions.node, manifest.minNodeVersion)) {
          throw new Error(
            `Release ${formatVersion(version)} requires Node.js >= ${formatVersion(manifest.minNodeVersion)}.`
          );
        }
        const archiveCheck = await verifyArchiveIntegrity(
          archivePath,
          manifest.archive.sha256,
          manifest.archive.size
        );
        if (!archiveCheck.ok) {
          throw new Error(archiveCheck.reason);
        }
        const stageDir = import_node_path7.default.join(this.stagingDir, `v${version}-${Date.now()}`);
        await import_promises6.default.mkdir(stageDir, { recursive: true });
        try {
          const extractResult = await extractAndVerifyRelease(archivePath, manifest, stageDir);
          if (!extractResult.ok) {
            throw new Error(extractResult.reason);
          }
          await import_promises6.default.writeFile(import_node_path7.default.join(stageDir, "release-manifest.json"), manifestBuffer);
          if (signatureBuffer) {
            await import_promises6.default.writeFile(import_node_path7.default.join(stageDir, "release-manifest.sig"), signatureBuffer);
          }
          const finalDir = this.getReleaseDir(version);
          const backupDir = `${finalDir}.old.${Date.now()}`;
          let movedOld = false;
          if (import_node_fs6.default.existsSync(finalDir)) {
            await import_promises6.default.rename(finalDir, backupDir);
            movedOld = true;
          }
          try {
            await import_promises6.default.rename(stageDir, finalDir);
          } catch (err) {
            if (movedOld && import_node_fs6.default.existsSync(backupDir)) {
              await import_promises6.default.rename(backupDir, finalDir).catch(() => {
              });
            }
            throw err;
          }
          if (movedOld) {
            await import_promises6.default.rm(backupDir, { recursive: true, force: true }).catch(() => {
            });
          }
          const state = await this.readState();
          const prevGood = state.currentVersion && state.currentVersion !== version && state.verifiedHealthy ? state.currentVersion : state.previousGoodVersion;
          const nextState = {
            ...state,
            currentVersion: version,
            previousGoodVersion: prevGood || null,
            lastUpdatedAt: (/* @__PURE__ */ new Date()).toISOString(),
            lastCheckedAt: (/* @__PURE__ */ new Date()).toISOString(),
            verifiedHealthy: false
          };
          await this.saveState(nextState);
          return {
            version,
            releaseDir: finalDir,
            entryPath: import_node_path7.default.resolve(finalDir, manifest.entry),
            manifest
          };
        } catch (err) {
          await import_promises6.default.rm(stageDir, { recursive: true, force: true }).catch(() => {
          });
          throw err;
        }
      }
      async checkAndApplyUpdate(hooks = {}) {
        await this.ensureRuntimeDirs();
        const installed = await this.getInstalledRelease();
        const state = await this.readState();
        if (!this.config.updates?.enabled) {
          return {
            status: installed ? "DISABLED_USING_LOCAL" : "UNAVAILABLE",
            installed,
            reason: "Automatic updates disabled in configuration."
          };
        }
        if (!this.github.isConfigured()) {
          return {
            status: installed ? "UNCONFIGURED_USING_LOCAL" : "UNCONFIGURED",
            installed,
            reason: "GitHub repository owner/repo is not configured."
          };
        }
        const maxRetries = Math.max(0, Math.min(5, Number(this.config.github?.maxRetries ?? 2)));
        const retryDelayMs = Math.max(1e3, Number(this.config.github?.retryDelayMs ?? 5e3));
        let lastError = null;
        for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
          try {
            hooks.onConnecting?.(attempt);
            const release = await this.github.fetchLatestRelease();
            hooks.onCheckingRelease?.(release);
            const remoteVersion = normalizeVersion(release.tagName || release.name);
            if (!remoteVersion) {
              const err = new Error(`GitHub release tag "${release.tagName}" is not valid semver.`);
              err.retryable = false;
              throw err;
            }
            state.lastCheckedAt = (/* @__PURE__ */ new Date()).toISOString();
            await this.saveState(state);
            if (installed && !isNewerVersion(remoteVersion, installed.version)) {
              hooks.onUpToDate?.(installed.version);
              return {
                status: "UP_TO_DATE",
                installed,
                latestVersion: remoteVersion
              };
            }
            if (state.failedVersions.includes(remoteVersion) && installed) {
              hooks.onSkippedFailedVersion?.(remoteVersion, installed.version);
              return {
                status: "SKIPPED_FAILED_VERSION",
                installed,
                latestVersion: remoteVersion
              };
            }
            hooks.onUpdateAvailable?.({
              installedVersion: installed?.version || null,
              latestVersion: remoteVersion
            });
            const manifestAsset = release.assets.find((a) => a.name === "release-manifest.json");
            const sigAsset = release.assets.find((a) => a.name === "release-manifest.sig");
            if (!manifestAsset) {
              const err = new Error("Release is missing required release-manifest.json asset.");
              err.retryable = false;
              throw err;
            }
            if (this.config.updates?.requireSignature !== false && !sigAsset) {
              const err = new Error("Release is missing required Ed25519 release-manifest.sig asset.");
              err.retryable = false;
              throw err;
            }
            const manifestBuf = await this.github.downloadAssetToBuffer(manifestAsset);
            const sigBuf = sigAsset ? await this.github.downloadAssetToBuffer(sigAsset, 64 * 1024) : null;
            if (this.config.updates?.requireSignature !== false) {
              const sigCheck = verifyEd25519Signature(
                manifestBuf,
                sigBuf,
                String(this.config.updates?.publicKeyPem || "").trim()
              );
              if (!sigCheck.ok) {
                const err = new Error(sigCheck.reason);
                err.retryable = false;
                throw err;
              }
            }
            let manifest;
            try {
              manifest = JSON.parse(manifestBuf.toString("utf8"));
            } catch {
              const err = new Error("Downloaded release-manifest.json is invalid JSON.");
              err.retryable = false;
              throw err;
            }
            const schema = validateReleaseManifestSchema(manifest);
            if (!schema.ok) {
              const err = new Error(schema.reason);
              err.retryable = false;
              throw err;
            }
            const archiveAsset = release.assets.find((a) => a.name === manifest.archive.name);
            if (!archiveAsset) {
              const err = new Error(`Release archive asset "${manifest.archive.name}" not found.`);
              err.retryable = false;
              throw err;
            }
            const stagedArchive = import_node_path7.default.join(this.stagingDir, `dl-${remoteVersion}-${Date.now()}.tar.gz`);
            try {
              hooks.onDownloadStart?.({ version: remoteVersion, totalBytes: archiveAsset.size || manifest.archive.size });
              await this.github.downloadAssetToFile(archiveAsset, stagedArchive, {
                onProgress: /* @__PURE__ */ __name((p) => hooks.onDownloadProgress?.({ ...p, version: remoteVersion }), "onProgress")
              });
              hooks.onDownloadComplete?.({ version: remoteVersion });
              const installedNew = await this.installVerifiedArchiveFromFiles({
                manifestBuffer: manifestBuf,
                signatureBuffer: sigBuf,
                archivePath: stagedArchive,
                hooks
              });
              return {
                status: "UPDATED",
                installed: installedNew,
                previousVersion: installed?.version || null,
                latestVersion: remoteVersion
              };
            } finally {
              await import_promises6.default.rm(stagedArchive, { force: true }).catch(() => {
              });
            }
          } catch (err) {
            lastError = err;
            this.logger?.error("Update attempt failed", {
              attempt: attempt + 1,
              error: err.message
            });
            const canRetry = attempt < maxRetries && (err.retryable === true || isRetryableError(err, err.statusCode));
            if (canRetry) {
              hooks.onRetry?.({
                attempt: attempt + 1,
                maxRetries,
                delayMs: retryDelayMs,
                reason: err.message,
                hasFallback: Boolean(installed)
              });
              await sleep(retryDelayMs);
              continue;
            }
            break;
          }
        }
        return {
          status: installed ? "FAILED_USING_LOCAL" : "FAILED",
          installed,
          error: lastError?.message || "Update failed."
        };
      }
    };
  }
});

// recorded.js
var recorded_exports = {};
function loadEnvFile(envPath) {
  if (!import_node_fs7.default.existsSync(envPath)) return;
  try {
    const lines = import_node_fs7.default.readFileSync(envPath, "utf8").split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      const key = line.slice(0, eq).trim();
      let val = line.slice(eq + 1).trim();
      if (val.startsWith('"') && val.endsWith('"') || val.startsWith("'") && val.endsWith("'")) {
        val = val.slice(1, -1);
      }
      if (process.env[key] === void 0) {
        process.env[key] = val;
      }
    }
  } catch {
  }
}
function loadLauncherConfig() {
  const configPath = import_node_path8.default.join(ROOT_DIR, "launcher.config.json");
  const defaults = {
    launcherVersion: "1.0.0",
    channel: "Stable",
    github: {
      owner: "",
      repo: "livegate-recorder",
      apiBaseUrl: "https://api.github.com",
      includePrereleases: false,
      timeoutMs: 15e3,
      maxRetries: 2,
      retryDelayMs: 5e3
    },
    updates: {
      enabled: true,
      allowLocalFallback: true,
      requireSignature: true,
      publicKeyPem: ""
    },
    server: {
      host: "127.0.0.1",
      port: 4300
    },
    diagnostics: {
      logDir: "runtime/logs",
      debug: false
    }
  };
  const embedded = globalThis.__EMBEDDED_LAUNCHER_CONFIG__ || null;
  const base = embedded ? {
    ...defaults,
    ...embedded,
    github: { ...defaults.github, ...embedded.github || {} },
    updates: { ...defaults.updates, ...embedded.updates || {} },
    server: { ...defaults.server, ...embedded.server || {} },
    diagnostics: { ...defaults.diagnostics, ...embedded.diagnostics || {} }
  } : defaults;
  if (!import_node_fs7.default.existsSync(configPath)) return base;
  const parsed = JSON.parse(import_node_fs7.default.readFileSync(configPath, "utf8"));
  return {
    ...base,
    ...parsed,
    github: { ...base.github, ...parsed.github || {} },
    updates: { ...base.updates, ...parsed.updates || {} },
    server: { ...base.server, ...parsed.server || {} },
    diagnostics: { ...base.diagnostics, ...parsed.diagnostics || {} }
  };
}
async function resolveGithubToken() {
  const fromEnv = String(
    process.env.LIVEGATE_RECORDER_GITHUB_TOKEN || process.env.GITHUB_TOKEN || ""
  ).trim();
  if (fromEnv) return fromEnv;
  try {
    const cookieMgr = new CookieManager({
      cookiesDir: import_node_path8.default.join(ROOT_DIR, "storage", "cookies")
    });
    const secret = await cookieMgr.loadSecret("github_auth");
    if (secret?.token) return String(secret.token).trim();
  } catch {
  }
  return "";
}
function launchCoreProcess({
  entryPath,
  version,
  workerAssetsDir,
  config,
  debug,
  devMode,
  ui,
  logger
}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let readyPayload = null;
    let runtimeStarted = false;
    const bufferedLogs = [];
    const child = (0, import_node_child_process2.fork)(entryPath, [], {
      cwd: ROOT_DIR,
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      env: {
        ...process.env,
        RECORDER_ROOT_DIR: ROOT_DIR,
        RECORDER_VERSION: version,
        RECORDER_LAUNCHER_VERSION: config.launcherVersion,
        RECORDER_CHANNEL: devMode ? "Development" : config.channel,
        RECORDER_HOST: process.env.RECORDER_HOST || config.server.host || "127.0.0.1",
        RECORDER_PORT: String(process.env.RECORDER_PORT || config.server.port || 4300),
        RECORDER_WORKER_ASSETS_DIR: workerAssetsDir || "",
        RECORDER_DEV_MODE: devMode ? "1" : "0",
        LIVEGATE_RECORDER_DEBUG: debug ? "1" : "0"
      }
    });
    const startupTimer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          child.kill();
        } catch {
        }
        reject(new Error("Recorder core failed to signal READY within 15 seconds."));
      }
    }, 15e3);
    child.stdout?.on("data", (chunk) => {
      const text = String(chunk).trim();
      if (text) logger.debug("core.stdout", { text });
    });
    child.stderr?.on("data", (chunk) => {
      const text = String(chunk).trim();
      if (text) {
        logger.error("core.stderr", { text });
        if (debug) ui.log("ERROR", text);
      }
    });
    const flushBufferedLogs = /* @__PURE__ */ __name(() => {
      runtimeStarted = true;
      while (bufferedLogs.length > 0) {
        const entry = bufferedLogs.shift();
        ui.log(entry.level, entry.message, entry.ts);
      }
    }, "flushBufferedLogs");
    child.on("message", (msg) => {
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "INIT_STEP") {
        if (msg.status === "warn") ui.stepWarn(msg.message);
        else if (msg.status === "fail") ui.stepFail(msg.message);
        else ui.stepOk(msg.message);
        logger.info(`init: ${msg.message}`);
        return;
      }
      if (msg.type === "READY") {
        if (!settled) {
          settled = true;
          clearTimeout(startupTimer);
          readyPayload = msg;
          resolve({ child, ready: readyPayload, flushBufferedLogs });
        }
        return;
      }
      if (msg.type === "LOG") {
        const lvl = String(msg.level || "INFO").toUpperCase();
        logger.write(lvl, msg.message || "", msg.meta);
        if (lvl === "DEBUG" && !debug) return;
        if (!runtimeStarted) {
          bufferedLogs.push({ level: lvl, message: msg.message || "", ts: msg.ts });
        } else {
          ui.log(lvl, msg.message || "", msg.ts);
        }
      }
    });
    child.once("exit", (code, signal) => {
      clearTimeout(startupTimer);
      if (!settled) {
        settled = true;
        reject(
          new Error(`Recorder core exited before ready (code=${code ?? "null"}, signal=${signal ?? "none"}).`)
        );
      }
    });
  });
}
async function main() {
  loadEnvFile(import_node_path8.default.join(ROOT_DIR, ".env"));
  const args = new Set(process.argv.slice(2));
  const devMode = args.has("--dev") || process.env.LIVEGATE_RECORDER_DEV === "1";
  const debug = args.has("--debug") || process.env.LIVEGATE_RECORDER_DEBUG === "1" || process.env.LIVEGATE_RECORDER_DEBUG === "true";
  const config = loadLauncherConfig();
  const logger = new DiagnosticLogger(import_node_path8.default.join(ROOT_DIR, config.diagnostics.logDir || "runtime/logs"), {
    debug: debug || config.diagnostics.debug
  });
  const ui = new TerminalUI();
  ui.renderHeader({
    launcherVersion: config.launcherVersion,
    channel: devMode ? "Development" : config.channel
  });
  ui.section("INITIALIZATION");
  if (!satisfiesMinVersion(process.versions.node, MIN_NODE_VERSION)) {
    ui.stepFail(`Node.js >= ${MIN_NODE_VERSION} required (found ${process.versions.node})`);
    process.exit(1);
  }
  ui.stepOk("Checking Node.js environment");
  ui.stepOk("Loading launcher configuration");
  const githubToken = await resolveGithubToken();
  const updater = new ReleaseUpdater({
    rootDir: ROOT_DIR,
    launcherConfig: config,
    githubToken,
    logger
  });
  let launchTarget = null;
  let updatesModeLabel = config.updates.enabled ? "Automatic" : "Manual";
  if (devMode) {
    updatesModeLabel = "Development";
    ui.stepOk("Running in development mode (local src/)");
    launchTarget = {
      version: config.launcherVersion,
      entryPath: import_node_path8.default.join(ROOT_DIR, "src", "core", "entry.js"),
      workerAssetsDir: "",
      isRelease: false
    };
  } else {
    const existing = await updater.getInstalledRelease();
    if (existing) {
      ui.stepOk(`Checking local installation (${formatVersion(existing.version)})`);
    } else {
      ui.stepOk("Checking local installation");
    }
    let connectedShown = false;
    const updateResult = await updater.checkAndApplyUpdate({
      onConnecting: /* @__PURE__ */ __name(() => {
        if (!connectedShown) {
          ui.stepOk("Connecting to GitHub");
          connectedShown = true;
        }
      }, "onConnecting"),
      onCheckingRelease: /* @__PURE__ */ __name(() => {
        ui.stepOk("Checking latest release");
      }, "onCheckingRelease"),
      onUpToDate: /* @__PURE__ */ __name((ver) => {
        ui.stepOk(`Recorder is up to date (${formatVersion(ver)})`);
      }, "onUpToDate"),
      onUpdateAvailable: /* @__PURE__ */ __name(({ installedVersion, latestVersion }) => {
        ui.renderUpdateAvailable({ installedVersion, latestVersion });
      }, "onUpdateAvailable"),
      onDownloadProgress: /* @__PURE__ */ __name((progress) => {
        ui.renderDownloadProgress(progress);
      }, "onDownloadProgress"),
      onDownloadComplete: /* @__PURE__ */ __name(() => {
        ui.endProgress();
        ui.stepOk("Downloading recorder core");
      }, "onDownloadComplete"),
      onSignatureVerified: /* @__PURE__ */ __name(() => {
        ui.stepOk("Verifying release signature");
      }, "onSignatureVerified"),
      onRetry: /* @__PURE__ */ __name(({ delayMs, reason, hasFallback }) => {
        ui.renderUpdateError({
          reason,
          hasFallback,
          retrySeconds: Math.round(delayMs / 1e3)
        });
      }, "onRetry")
    });
    if (updateResult.status === "UPDATED") {
      ui.stepOk(`Release verified: ${formatVersion(updateResult.installed.version)}`);
      ui.stepOk("Installing verified release");
      launchTarget = {
        version: updateResult.installed.version,
        entryPath: updateResult.installed.entryPath,
        workerAssetsDir: import_node_path8.default.join(updateResult.installed.releaseDir, "worker-assets"),
        isRelease: true
      };
    } else if (updateResult.installed) {
      if (updateResult.status === "FAILED_USING_LOCAL") {
        ui.renderUpdateError({
          reason: updateResult.error || "Unable to reach GitHub",
          hasFallback: true
        });
        ui.stepWarn(`Using last verified release (${formatVersion(updateResult.installed.version)})`);
      } else if (updateResult.status === "UNCONFIGURED_USING_LOCAL") {
        ui.stepWarn("GitHub repository not configured; using local verified release");
        updatesModeLabel = "Local Release";
      }
      launchTarget = {
        version: updateResult.installed.version,
        entryPath: updateResult.installed.entryPath,
        workerAssetsDir: import_node_path8.default.join(updateResult.installed.releaseDir, "worker-assets"),
        isRelease: true
      };
    } else {
      ui.renderUpdateError({
        reason: updateResult.error || updateResult.reason || "No verified recorder release is installed and GitHub download failed.",
        hasFallback: false
      });
      ui.stepFail("Cannot start without a verified recorder core.");
      ui.writeln(
        "  Configure github.owner/repo in launcher.config.json, run `npm run release:install-local`, or start with `node recorded.js --dev`.\n"
      );
      process.exit(1);
    }
  }
  let activeChild = null;
  let readyInfo = null;
  let flushLogs = null;
  try {
    const booted = await launchCoreProcess({
      entryPath: launchTarget.entryPath,
      version: launchTarget.version,
      workerAssetsDir: launchTarget.workerAssetsDir,
      config,
      debug,
      devMode,
      ui,
      logger
    });
    activeChild = booted.child;
    readyInfo = booted.ready;
    flushLogs = booted.flushBufferedLogs;
    if (launchTarget.isRelease) {
      await updater.markReleaseHealthy(launchTarget.version);
    }
  } catch (err) {
    logger.error("Core startup failed", { error: sanitizeError(err, true) });
    ui.stepFail(`Startup failed: ${sanitizeError(err, false)}`);
    if (launchTarget.isRelease) {
      const rollback = await updater.rollbackToPreviousGood(launchTarget.version, err.message);
      if (rollback.ok) {
        ui.stepWarn(`Rolling back to previous verified release (${formatVersion(rollback.version)})`);
        const booted = await launchCoreProcess({
          entryPath: rollback.entryPath,
          version: rollback.version,
          workerAssetsDir: import_node_path8.default.join(rollback.releaseDir, "worker-assets"),
          config,
          debug,
          devMode: false,
          ui,
          logger
        });
        activeChild = booted.child;
        readyInfo = booted.ready;
        flushLogs = booted.flushBufferedLogs;
      } else {
        ui.stepFail(rollback.reason);
        process.exit(1);
      }
    } else {
      process.exit(1);
    }
  }
  ui.renderReady({
    version: readyInfo.version || launchTarget.version,
    dashboardUrl: readyInfo.url,
    updatesMode: updatesModeLabel
  });
  ui.renderRuntimeHeader();
  ui.log("INFO", "Recorder initialized");
  flushLogs?.();
  activeChild.on("message", async (msg) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "CHECK_UPDATE_REQUEST") {
      try {
        const res = await updater.checkAndApplyUpdate({});
        activeChild.send({
          type: "UPDATE_STATUS",
          status: res.status,
          installedVersion: res.installed?.version || launchTarget.version,
          latestVersion: res.latestVersion || null,
          error: res.error || null,
          checkedAt: (/* @__PURE__ */ new Date()).toISOString()
        });
      } catch (err) {
        activeChild.send({
          type: "UPDATE_STATUS",
          status: "FAILED",
          installedVersion: launchTarget.version,
          error: sanitizeError(err, false),
          checkedAt: (/* @__PURE__ */ new Date()).toISOString()
        });
      }
    }
  });
  let shuttingDown = false;
  const initiateShutdown = /* @__PURE__ */ __name(async (signalName) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info(`Received ${signalName}, initiating graceful shutdown`);
    ui.renderShutdownStart();
    if (activeChild && activeChild.exitCode === null) {
      const donePromise = new Promise((resolve) => {
        const onMsg = /* @__PURE__ */ __name((msg) => {
          if (msg?.type === "SHUTDOWN_STEP") {
            if (msg.status === "warn") ui.stepWarn(msg.message);
            else ui.stepOk(msg.message);
          } else if (msg?.type === "SHUTDOWN_COMPLETE") {
            resolve();
          }
        }, "onMsg");
        activeChild.on("message", onMsg);
        activeChild.once("exit", () => resolve());
        try {
          activeChild.send({ type: "SHUTDOWN", reason: signalName });
        } catch {
          resolve();
        }
      });
      const timeout = new Promise((resolve) => setTimeout(resolve, 12e3));
      await Promise.race([donePromise, timeout]);
      if (activeChild.exitCode === null) {
        try {
          activeChild.kill("SIGKILL");
        } catch {
        }
      }
    }
    ui.renderShutdownComplete();
    process.exit(0);
  }, "initiateShutdown");
  process.on("SIGINT", () => void initiateShutdown("SIGINT"));
  process.on("SIGTERM", () => void initiateShutdown("SIGTERM"));
  activeChild.once("exit", (code) => {
    if (!shuttingDown) {
      ui.log("ERROR", `Recorder core exited unexpectedly (code ${code ?? "null"})`);
      logger.error("Core exited unexpectedly", { code });
      process.exit(code || 1);
    }
  });
}
var import_node_child_process2, import_node_fs7, import_node_path8, import_node_url, import_meta, ROOT_DIR, MIN_NODE_VERSION;
var init_recorded = __esm({
  "recorded.js"() {
    import_node_child_process2 = require("node:child_process");
    import_node_fs7 = __toESM(require("node:fs"), 1);
    import_node_path8 = __toESM(require("node:path"), 1);
    import_node_url = require("node:url");
    init_cookieManager();
    init_cli();
    init_diagnosticLog();
    init_redact();
    init_updater();
    init_version();
    import_meta = {};
    ROOT_DIR = typeof __dirname === "string" ? __dirname : import_node_path8.default.dirname((0, import_node_url.fileURLToPath)(import_meta.url));
    MIN_NODE_VERSION = "22.5.0";
    __name(loadEnvFile, "loadEnvFile");
    __name(loadLauncherConfig, "loadLauncherConfig");
    __name(resolveGithubToken, "resolveGithubToken");
    __name(launchCoreProcess, "launchCoreProcess");
    __name(main, "main");
    main().catch((err) => {
      console.error(`
  \u2716 FATAL: ${sanitizeError(err, process.env.LIVEGATE_RECORDER_DEBUG === "1")}
`);
      process.exit(1);
    });
  }
});

// standalone-launcher-entry.js
globalThis.__EMBEDDED_LAUNCHER_CONFIG__ = { "launcherVersion": "1.0.0", "channel": "Stable", "github": { "owner": "noirelle", "repo": "recorder-releases", "apiBaseUrl": "https://api.github.com", "includePrereleases": false, "timeoutMs": 15e3, "maxRetries": 2, "retryDelayMs": 5e3 }, "updates": { "enabled": true, "allowLocalFallback": true, "requireSignature": true, "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAeADfS/ORxJBLaj9ll25vj9+AaothWVpHarKVGqTwPdI=\n-----END PUBLIC KEY-----" }, "server": { "host": "127.0.0.1", "port": 4300 }, "diagnostics": { "logDir": "runtime/logs", "debug": false } };
init_recorded();
