// Sinks: the places where a value that came from a visitor does something to your server. The Shield looks at the request and guesses from
// its shape; a sink looks at what the value does at the moment it is used. Wrapping the few calls that matter (a SQL string you build, a
// path you open, a PostgREST filter, an object you hand to .insert()) catches an attack the Shield missed, with almost no false positives,
// because the question asked is exact: did this input change the STRUCTURE of the query, or leave the folder it should stay in?
//
//   import { createGuard } from '@bitora/guard'
//   import { createSinks } from '@bitora/guard/sinks'      (Node: it uses node:path)
//   const guard = createGuard({ secret: process.env.BITORA_SECRET })
//   const sink = createSinks(guard)
//
//   sink.sql(query, [req.query.id])          // the SQL text you built and the values the visitor controls
//   sink.path('/srv/uploads', req.query.f)   // the path inside the folder it must stay in
//   sink.filterValue(req.query.name)         // a value you put inside a PostgREST .or('name.eq.' + v)
//   sink.pick(req.body, ['name', 'email'])   // only the fields you allow reach .insert() / .update()
//   sink.upload(bytes, { name, allow })      // what the file really is, and a name of your own to keep it under
//
// In "observe" mode a sink never throws: it lets the call through and reports (the NAME of the sink, never the value). In "enforce" it throws
// a BlockedSinkError. Without an active licence, like the rest of the package, it does nothing. This code was written from the public idea of
// checking the structure of a query; it is not derived from any other firewall.
import path from 'node:path'
import { randomUUID } from 'node:crypto'

export class BlockedSinkError extends Error {
  constructor(sink) {
    super('blocked by @bitora/guard: unsafe ' + sink)
    this.name = 'BlockedSinkError'
    this.sink = sink
  }
}

// ---- a small SQL tokenizer: enough to tell whether a piece of text stayed inside one value ----
// Tokens: string literals ('...' with '' as an escaped quote), quoted identifiers ("..." or `...`), comments (-- # /* */), numbers, words and
// single punctuation marks. Whitespace is skipped.
export function tokenizeSql(sql) {
  const tokens = []
  const n = sql.length
  let i = 0
  while (i < n) {
    const c = sql[i]
    if (/\s/.test(c)) {
      i++
      continue
    }
    const start = i
    if (c === "'") {
      i++
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") i += 2
        else if (sql[i] === "'") {
          i++
          break
        } else if (sql[i] === '\\' && i + 1 < n) i += 2
        else i++
      }
      tokens.push({ type: 'string', start, end: i })
    } else if (c === '"' || c === '`') {
      i++
      while (i < n && sql[i] !== c) i++
      i = Math.min(n, i + 1)
      tokens.push({ type: 'ident', start, end: i })
    } else if (c === '-' && sql[i + 1] === '-') {
      while (i < n && sql[i] !== '\n') i++
      tokens.push({ type: 'comment', start, end: i })
    } else if (c === '#') {
      while (i < n && sql[i] !== '\n') i++
      tokens.push({ type: 'comment', start, end: i })
    } else if (c === '/' && sql[i + 1] === '*') {
      const close = sql.indexOf('*/', i + 2)
      i = close < 0 ? n : close + 2
      tokens.push({ type: 'comment', start, end: i })
    } else if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(sql[i + 1] || ''))) {
      while (i < n && /[0-9a-fx.eE]/.test(sql[i])) i++
      tokens.push({ type: 'number', start, end: i })
    } else if (/[A-Za-z_@$]/.test(c)) {
      while (i < n && /[A-Za-z0-9_@$]/.test(sql[i])) i++
      tokens.push({ type: 'word', start, end: i })
    } else {
      i++
      tokens.push({ type: 'punct', start, end: i })
    }
  }
  return tokens
}

// Did the text at [s, e) stay inside ONE token of the query (a string, a number, a word)? If it spans several, or it opened or closed a
// quote, or it started a comment, the visitor changed the structure of the statement.
function stayedInOneToken(tokens, s, e) {
  const over = tokens.filter((t) => t.start < e && t.end > s)
  if (over.length !== 1) return over.length === 0 // whitespace only: nothing to change
  const t = over[0]
  if (t.type === 'comment' || t.type === 'punct') return false
  return t.start <= s && t.end >= e
}

// sqlStructure says whether any of the inputs changed the structure of the SQL text where it appears in it.
export function sqlStructure(query, inputs) {
  const q = String(query)
  const tokens = tokenizeSql(q)
  for (const raw of inputs || []) {
    if (typeof raw !== 'string' && typeof raw !== 'number') continue
    const input = String(raw)
    if (input.length < 2 || input.length > 500) continue
    let from = 0
    for (let k = 0; k < 10; k++) {
      const at = q.indexOf(input, from)
      if (at < 0) break
      if (!stayedInOneToken(tokens, at, at + input.length)) return { injected: true }
      from = at + 1
    }
  }
  return { injected: false }
}

// ---- uploaded files: what a file is, by its content ----
// The visitor writes the name, the extension and the declared type; only the bytes say what the file is.
const ascii = (b, from, to) => String.fromCharCode(...b.subarray(from, Math.min(to, b.length)))
const starts = (b, ...sig) => sig.every((x, i) => b[i] === x)
const TYPES = {
  png: 'image/png', jpg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', heic: 'image/heic', bmp: 'image/bmp', ico: 'image/x-icon',
  pdf: 'application/pdf', zip: 'application/zip', gz: 'application/gzip', mp4: 'video/mp4', webm: 'video/webm', mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', txt: 'text/plain',
  // what a server or a browser runs: only when you ask for it by name in "allow"
  svg: 'image/svg+xml', html: 'text/html', xml: 'application/xml', php: 'application/x-httpd-php', script: 'text/x-script', exe: 'application/x-msdownload', elf: 'application/x-executable',
}
const ACTIVE = new Set(['svg', 'html', 'xml', 'php', 'script', 'exe', 'elf'])
const ALIASES = { jpeg: 'jpg', jpe: 'jpg', heif: 'heic', m4v: 'mp4', csv: 'txt', md: 'txt', htm: 'html' }
// An extension that a web server may hand to an interpreter, anywhere in the name: Apache runs foto.php.jpg with some configurations.
const RUNS = /\.(?:php\d?|phtml|phar|pht|asp|aspx|ashx|jsp|jspx|cgi|exe)(?:\.|$)/i
const RUNS_LAST = /\.(?:svgz?|x?html?|shtml|js|mjs|xml|xsl|sh|bat|cmd|ps1|py|pl|rb|jar|war)$/i

function indexOfAscii(b, text, limit) {
  return Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, limit)).indexOf(text, 0, 'latin1')
}

// sniffFile(bytes) -> 'png', 'jpg', 'pdf'… or 'unknown'.
export function sniffFile(b) {
  if (starts(b, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'png'
  if (starts(b, 0xff, 0xd8, 0xff)) return 'jpg'
  const head = ascii(b, 0, 16)
  if (/^GIF8[79]a/.test(head)) return 'gif'
  if (head.startsWith('RIFF') && head.slice(8, 12) === 'WEBP') return 'webp'
  if (head.startsWith('RIFF') && head.slice(8, 12) === 'WAVE') return 'wav'
  if (head.slice(4, 8) === 'ftyp') {
    const brand = head.slice(8, 12)
    return /^avi[fs]/.test(brand) ? 'avif' : /^(?:hei[cxms]|hev[cx]|mif1|msf1)/.test(brand) ? 'heic' : 'mp4'
  }
  if (head.startsWith('%PDF-')) return 'pdf'
  if (head.startsWith('PK\x03\x04')) {
    const limit = 1 << 20
    return indexOfAscii(b, 'word/document', limit) > 0 ? 'docx' : indexOfAscii(b, 'xl/workbook', limit) > 0 ? 'xlsx' : indexOfAscii(b, 'ppt/presentation', limit) > 0 ? 'pptx' : 'zip'
  }
  if (starts(b, 0x1f, 0x8b)) return 'gz'
  if (starts(b, 0x1a, 0x45, 0xdf, 0xa3)) return 'webm'
  if (head.startsWith('OggS')) return 'ogg'
  if (head.startsWith('ID3') || (b[0] === 0xff && (b[1] & 0xe6) === 0xe2)) return 'mp3'
  if (head.startsWith('\x7fELF')) return 'elf'
  if (head.startsWith('MZ')) return 'exe'
  if (head.startsWith('BM') && b.length > 26 && b[6] === 0 && b[7] === 0) return 'bmp'
  if (starts(b, 0, 0, 1, 0)) return 'ico'
  // text: whatever has no control characters. What matters is whether somebody would run it.
  const sample = b.subarray(0, 4096)
  for (const c of sample) if (c < 9 || (c > 13 && c < 32 && c !== 27)) return 'unknown'
  const text = Buffer.from(sample).toString('utf8').replace(/^\uFEFF/, '').trimStart()
  if (/<\?(?:php|=)/i.test(text)) return 'php'
  if (text.startsWith('#!')) return 'script'
  if (/<svg[\s>]/i.test(text)) return 'svg'
  if (/^<(?:!doctype html|html|head|body|script|iframe|img|div|meta|a)\b/i.test(text) || /<script[\s>]/i.test(text)) return 'html'
  if (text.startsWith('<?xml')) return 'xml'
  return 'txt'
}

function toBytes(data) {
  if (data instanceof Uint8Array) return data
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (typeof data === 'string') return Buffer.from(data)
  return null
}

// inspectUpload(bytes, { name, allow, maxBytes }) -> { ext, type, reasons }. No reasons: the file is one of the kinds you accept.
export function inspectUpload(data, { name = '', allow = ['png', 'jpg', 'gif', 'webp', 'pdf'], maxBytes = 10 * 1024 * 1024 } = {}) {
  const bytes = toBytes(data)
  if (!bytes) throw new TypeError('sink.upload needs the bytes of the file: new Uint8Array(await file.arrayBuffer())')
  const wanted = new Set(allow.map((a) => String(a).toLowerCase().replace(/^\./, '')).map((a) => ALIASES[a] || a))
  const reasons = []
  if (bytes.length === 0) return { ext: 'bin', type: 'application/octet-stream', reasons: ['empty'] }
  if (bytes.length > maxBytes) reasons.push('too_large')
  const kind = sniffFile(bytes)
  if (!wanted.has(kind)) reasons.push(ACTIVE.has(kind) ? 'active_content' : 'type_not_allowed')
  // the file is what it says and carries a program inside (a comment of a JPEG with PHP): it runs if somebody manages to include it
  else if (!ACTIVE.has(kind) && kind !== 'txt' && indexOfAscii(bytes, '<?php', maxBytes) >= 0) reasons.push('embedded_code')
  const n = String(name)
  if (/[\0/\\]/.test(n) || /^\.ht/i.test(n) || RUNS.test(n) || (RUNS_LAST.test(n) && !wanted.has((ALIASES[n.split('.').pop().toLowerCase()] || n.split('.').pop().toLowerCase())))) reasons.push('executable_name')
  return { ext: TYPES[kind] ? kind : 'bin', type: TYPES[kind] || 'application/octet-stream', reasons }
}

export function createSinks(guard) {
  const on = () => typeof guard?.licensed !== 'function' || guard.licensed()
  const enforcing = () => guard?.options?.mode === 'enforce'
  const flag = (name, a = {}) => {
    try {
      guard?.note?.('sink_blocked', { param: name, ip: a.ip, ipSource: a.ipSource })
    } catch {
      /* reporting never changes the outcome */
    }
    if (enforcing()) throw new BlockedSinkError(name)
  }

  return {
    // sql(query, inputs): throws (enforce) or reports (observe) if a value of the visitor changed the structure of the query you built.
    // Prefer parameterised queries; this is for the places where you still build SQL as text. Returns the query.
    sql(query, inputs, a) {
      if (on() && sqlStructure(query, inputs).injected) flag('sql', a)
      return query
    },

    // path(base, ...parts): the resolved path, which must stay inside base. Returns it.
    path(base, ...parts) {
      const root = path.resolve(base)
      const full = path.resolve(root, ...parts.map(String))
      if (on() && full !== root && !full.startsWith(root + path.sep)) flag('path')
      return full
    },

    // filterValue(v): a value you are about to put inside a PostgREST filter string, like .or('name.eq.' + v). A comma or a parenthesis in it
    // adds conditions to the filter. Returns the value, or (when it is unsafe and you are not enforcing) the value quoted so it stays one value.
    filterValue(value, a) {
      const v = String(value)
      if (!on() || !/[,()]/.test(v)) return v
      flag('postgrest-filter', a)
      return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'
    },

    // upload(bytes, { name, allow, maxBytes }): what an uploaded file really is, read from its content, and a random name with the extension of that content
    // to keep it under. Returns { ok, name, ext, type, reasons }. Never keep a file under the name the visitor sent. In "observe" it reports and you decide
    // with ok; in "enforce" it throws. The report carries the reason, never the name or the content of the file.
    upload(data, options = {}, a) {
      const r = inspectUpload(data, options)
      const ok = !on() || r.reasons.length === 0
      if (!ok) flag('upload.' + r.reasons[0], a)
      return { ok, name: randomUUID() + '.' + r.ext, ext: r.ext, type: r.type, reasons: ok ? [] : r.reasons }
    },

    // pick(body, allowed): only the fields you list reach your insert or update. This is a fix, not a detection: the extra fields are always
    // dropped, and a visitor who sent some (role, is_admin, price…) is reported by field NAME.
    pick(body, allowed) {
      if (!on() || body === null || typeof body !== 'object') return body
      const out = {}
      const extra = []
      for (const k of Object.keys(body)) {
        if (allowed.includes(k)) out[k] = body[k]
        else extra.push(k)
      }
      if (extra.length) {
        try {
          guard?.note?.('sink_blocked', { param: 'mass-assignment' })
        } catch {
          /* ignore */
        }
      }
      return out
    },
  }
}
