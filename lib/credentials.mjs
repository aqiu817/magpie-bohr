// 凭据读取 —— 三种来源归一到 { jwt, source }：
//   1. paste：用户直接粘贴 brmToken JWT（或整段 cookie 头）
//   2. desktop：玻尔·科学空间桌面端本地凭据自动读取（EBWebView cookie 罐 + localStorage LevelDB）
//   3. browser：浏览器登录回流（lib/browser-login.mjs 起本地回调页，用户在网页登录后把
//      brmToken cookie 送回本地端口）
//
// brmToken 是 RS256 JWT（180 天有效，实测 exp-orig_iat≈15552000s），明文出现在：
//   - %LOCALAPPDATA%\com.bohrium.scix\.cookies（JSON 数组，domain Suffix bohrium.com）
//   - %LOCALAPPDATA%\com.bohrium.scix\EBWebView\Default\Local Storage\leveldb\*.log
//     （键 scix-auth-token:prod，Tauri localStorage）
// 两者都是当前用户 DPAPI 保护之外的普通文件（本地应用数据），读前校验 JWT 形状。

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs"
import { homedir, platform } from "node:os"
import { join } from "node:path"
import { jwtIdentity } from "./catalog.mjs"

// 桌面端（Tauri）数据目录候选：Windows %LOCALAPPDATA%\com.bohrium.scix（实锤）；
// macOS 官方有桌面端（下载页实锤），Tauri app_data_dir 惯例在 ~/Library/Application
// Support/<identifier>。**issue #2 实锤（calonye，2026-12-16）：国内版 App 是
// /Applications/玻尔·科学空间.app，数据目录用中文名（en 站下载也一样）**；
// **calonye 0.2.5 复测实锤（2026-12-17）：其目录就是 com.bohrium.scix（app 设置页
// 可见），但 Windows 形状的 .cookies/EBWebView 都不在——macOS WKWebView 的存储
// 散在子目录二进制文件里，靠 scanDirForJwt 兜底**。identifier 形状不唯一，
// 多候选尝试，读不到就回落。
export const SCIX_DATA_DIRS = [
  process.env.LOCALAPPDATA && join(process.env.LOCALAPPDATA, "com.bohrium.scix"),
  join(homedir(), "Library", "Application Support", "com.bohrium.scix"),
  // 国内版 macOS（issue #2 实锤）：中文名目录
  join(homedir(), "Library", "Application Support", "玻尔·科学空间"),
  // 其它可能的 identifier 形状（未真机验证，多试无害）
  join(homedir(), "Library", "Application Support", "cn.com.bohrium.scix"),
  join(homedir(), "Library", "Application Support", "com.bohrium.sci"),
  join(homedir(), ".local", "share", "com.bohrium.scix"),
].filter(Boolean)

// 兼容旧名（单路径）：首候选。
export const SCIX_LOCALAPPDATA = SCIX_DATA_DIRS[0]

const JWT_RE = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{32,}$/

export function looksLikeJwt(s) {
  return JWT_RE.test(String(s || "").trim())
}

// 粘贴材料 → JWT。接受三种形状：裸 JWT、`brmToken=<jwt>` cookie 对、
// DevTools 复制的整行 Cookie 头（在里面找 brmToken / sso-brmToken）。
export function parsePastedJwt(input) {
  const text = String(input || "").trim()
  if (!text) return null
  if (looksLikeJwt(text)) return text
  // cookie 对 / Cookie 头：按分号拆
  const pairs = text.split(/[\n;]+/)
  let sso = null
  for (const pair of pairs) {
    const eq = pair.indexOf("=")
    if (eq < 0) continue
    const name = pair.slice(0, eq).trim()
    const value = pair.slice(eq + 1).trim()
    if (name === "brmToken" && looksLikeJwt(value)) return value
    if (name === "sso-brmToken" && looksLikeJwt(value)) sso = value
  }
  return sso
}

// .cookies 文件 → brmToken（数组条目 {raw_cookie, domain}）。
export function readCookiesFile(path = join(SCIX_LOCALAPPDATA, ".cookies")) {
  if (!existsSync(path)) return null
  try {
    const arr = JSON.parse(readFileSync(path, "utf8"))
    if (!Array.isArray(arr)) return null
    let sso = null
    for (const c of arr) {
      const raw = String(c?.raw_cookie || "")
      const eq = raw.indexOf("=")
      if (eq < 0) continue
      const name = raw.slice(0, eq).trim()
      const value = raw.slice(eq + 1, raw.indexOf(";") < 0 ? undefined : raw.indexOf(";")).trim()
      const domain = c?.domain || {}
      const isBohrium = domain.Suffix === "bohrium.com" || (typeof domain === "string" && domain.includes("bohrium.com"))
      if (!isBohrium) continue
      if (name === "brmToken" && looksLikeJwt(value)) return value
      if (name === "sso-brmToken" && looksLikeJwt(value)) sso = value
    }
    return sso
  } catch {
    return null
  }
}

// localStorage LevelDB 日志 → brmToken。LevelDB .log/.ldb 是追加型记录，
// 键值明文可见；拿「最新 exp」的那条（登录会刷新）。
export function readLocalStorageJwt(dir = join(SCIX_LOCALAPPDATA, "EBWebView", "Default", "Local Storage", "leveldb")) {
  if (!existsSync(dir)) return null
  const re = /scix-auth-token:prod[\s\S]{0,40}?(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{32,})/g
  let best = null
  let bestExp = 0
  for (const name of readdirSync(dir)) {
    if (!/\.(log|ldb)$/.test(name)) continue
    let buf
    try {
      buf = readFileSync(join(dir, name))
    } catch {
      continue // 被桌面端锁住的文件跳过
    }
    const text = buf.toString("latin1")
    for (const m of text.matchAll(re)) {
      const token = m[1]
      const id = jwtIdentity(token)
      if (id && id.exp > bestExp) {
        bestExp = id.exp
        best = token
      }
    }
  }
  return best
}

// 桌面端自动读取：逐候选目录试 .cookies（结构化）→ localStorage → 全树字节扫描。
// @returns {{ok:true, jwt:string, source:string, identity:object} | {ok:false, reason:string}}
export function readDesktopJwt() {
  const existing = SCIX_DATA_DIRS.filter((d) => existsSync(d))
  if (!existing.length) return { ok: false, reason: "not-installed" }
  for (const dir of existing) {
    const fromCookies = readCookiesFile(join(dir, ".cookies"))
    if (fromCookies) {
      const id = jwtIdentity(fromCookies)
      if (id && !id.expired) return { ok: true, jwt: fromCookies, source: "cookies", identity: id }
    }
    const fromLs = readLocalStorageJwt(join(dir, "EBWebView", "Default", "Local Storage", "leveldb"))
    if (fromLs) {
      const id = jwtIdentity(fromLs)
      if (id && !id.expired) return { ok: true, jwt: fromLs, source: "local-storage", identity: id }
    }
    // 通用兜底（issue #2 的 calonye：macOS 目录名对了仍读不到——WKWebView 的
    // 存储形状与 Windows WebView2 不同，凭据散在 WebKit/HTTPStorages 等
    // 二进制文件里，路径无法枚举固定，只能字节扫描）。
    const fromScan = scanDirForJwt(dir)
    if (fromScan) {
      const id = jwtIdentity(fromScan)
      if (id && !id.expired) return { ok: true, jwt: fromScan, source: "scan", identity: id }
    }
  }
  return { ok: false, reason: "not-signed-in" }
}

// 受限全树 JWT 字节扫描：在数据目录（≤2 层深）里找 eyJ… JWT 形状的连续字节段。
// 只挑已知安全的存储文件类型（LevelDB/SQLite/cookie/文本），跳过符号链接与
// 巨型文件；正则限定 JWT 字符集，从二进制里抠出凭据后仍过 jwtIdentity 校验。
const SCAN_MAX_DEPTH = 2
const SCAN_MAX_FILE_BYTES = 32 * 1024 * 1024
const SCAN_NAME_RE = /\.(log|ldb|sst|db|sqlite(-wal|-shm)?|sqlite3|binarycookies|txt|json|cookie|localstorage)$/i
const SCAN_JWT_RE = /(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{32,})/g

function scanDirForJwt(dir) {
  let best = null
  let bestExp = 0
  const walk = (path, depth) => {
    let entries
    try {
      entries = readdirSync(path, { withFileTypes: true })
    } catch {
      return
    }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue
      const full = join(path, e.name)
      if (e.isDirectory()) {
        if (depth < SCAN_MAX_DEPTH) walk(full, depth + 1)
        continue
      }
      if (!SCAN_NAME_RE.test(e.name)) continue
      let buf
      try {
        if (statSync(full).size > SCAN_MAX_FILE_BYTES) continue
        buf = readFileSync(full)
      } catch {
        continue // 被桌面端锁住的文件跳过
      }
      const text = buf.toString("latin1")
      for (const m of text.matchAll(SCAN_JWT_RE)) {
        const id = jwtIdentity(m[1])
        if (id && id.exp > bestExp) {
          bestExp = id.exp
          best = m[1]
        }
      }
    }
  }
  walk(dir, 0)
  return best
}

// 统一入口：优先显式粘贴，其次桌面端。
export function resolveJwt(input) {
  const pasted = parsePastedJwt(input)
  if (pasted) {
    const id = jwtIdentity(pasted)
    if (id?.expired) return { ok: false, reason: "expired", identity: id }
    return { ok: true, jwt: pasted, source: "paste", identity: id }
  }
  const desktop = readDesktopJwt()
  if (desktop.ok) return { ...desktop, identity: jwtIdentity(desktop.jwt) }
  if (!input) return desktop
  return { ok: false, reason: "invalid-input" }
}

export const _internal = { JWT_RE, SCIX_LOCALAPPDATA, SCIX_DATA_DIRS, scanDirForJwt }
