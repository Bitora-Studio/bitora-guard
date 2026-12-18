// What is an internal address. One place, no Node-only imports (it also runs on the edge), used by guardFetch (which refuses to connect to the inside of
// your network) and by the shield (which recognises a request that tries to aim your server at it).
//
// The rule behind every function here: an address is judged by its NUMBER, never by how it is written. A host name or an address can be spelled in many ways
// (10.0.0.1 is also 167772161, 012.0.0.1, 0xa000001, ::ffff:10.0.0.1, ::ffff:a00:1, 10.1) and a name such as 10.0.0.1.evil.com starts with the same characters
// as an address without being one. Comparing the text with a list of prefixes or a regular expression gets both wrong. So: the URL parser of the platform
// (the WHATWG one, which turns the old spellings into dotted decimal) reads the host, the address is parsed into numbers, an IPv4 address inside an IPv6 one
// is judged by the IPv4 address, and the numbers are compared with the ranges.

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

// 4 for a dotted-decimal IPv4 address, 6 for an IPv6 address (with or without brackets), 0 otherwise.
export function ipKind(ip) {
  const s = String(ip).replace(/^\[|\]$/g, '')
  const m = V4.exec(s)
  if (m) return m.slice(1).every((x) => Number(x) <= 255 && !(x.length > 1 && x.startsWith('0'))) ? 4 : 0
  return s.includes(':') && groups(s) ? 6 : 0
}

// Expands an IPv6 address into its eight 16-bit groups (an embedded IPv4 tail counts as two groups). null if malformed.
export function groups(ip) {
  let s = ip.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0]
  const v4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s)
  if (v4) {
    const n = v4.slice(1).map(Number)
    if (n.some((x) => x > 255)) return null
    s = s.slice(0, v4.index) + ((n[0] << 8) | n[1]).toString(16) + ':' + ((n[2] << 8) | n[3]).toString(16)
  }
  const halves = s.split('::')
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(':') : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null
  const all = [...head, ...Array(fill).fill('0'), ...tail].map((h) => parseInt(h || '0', 16))
  return all.length === 8 && all.every((x) => x >= 0 && x <= 0xffff) ? all : null
}

function publicV4(a, b, c, d) {
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false // this network, private, loopback, multicast and reserved
  if (a === 100 && b >= 64 && b <= 127) return false // carrier-grade NAT
  if (a === 169 && b === 254) return false // link-local, where the cloud metadata service lives
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 192 && b === 0 && c === 0) return false // IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return false // documentation
  if (a === 198 && (b === 18 || b === 19)) return false // benchmarking
  if (a === 198 && b === 51 && c === 100) return false
  if (a === 203 && b === 0 && c === 113) return false
  return true
}

// isPublicIp says whether an address is one a visitor on the internet could be sending you to on purpose without it being
// your own network: not private, loopback, link-local, carrier-grade NAT, multicast, documentation or reserved. IPv6
// addresses that carry an IPv4 address (mapped, NAT64, 6to4) are judged by the IPv4 address inside.
export function isPublicIp(ip) {
  const kind = ipKind(ip)
  if (kind === 4) {
    const [a, b, c, d] = String(ip).split('.').map(Number)
    return publicV4(a, b, c, d)
  }
  if (kind !== 6) return false
  const g = groups(String(ip))
  if (!g) return false
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g
  const embedded = (hi, lo) => publicV4(hi >> 8, hi & 255, lo >> 8, lo & 255)
  if (g.every((x) => x === 0) || (g.slice(0, 7).every((x) => x === 0) && g7 === 1)) return false // :: and ::1
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return embedded(g6, g7) // ::ffff:a.b.c.d
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return embedded(g6, g7) // ::a.b.c.d (deprecated)
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return embedded(g6, g7) // NAT64
  if (g0 === 0x2002) return embedded(g1, g2) // 6to4
  if ((g0 & 0xfe00) === 0xfc00) return false // unique local
  if ((g0 & 0xffc0) === 0xfe80) return false // link-local
  if ((g0 & 0xffc0) === 0xfec0) return false // site-local (deprecated): the old private range of IPv6
  if ((g0 & 0xff00) === 0xff00) return false // multicast
  if (g0 === 0x2001 && g1 === 0x0db8) return false // documentation
  if (g0 === 0x2001 && g1 === 0) return false // Teredo: a tunnel that embeds an IPv4 address
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return false // discard
  return true
}

// isPrivateIp says whether a CLIENT address belongs to a private network: the range of your own proxies and machines (10/8, 172.16/12, 192.168/16, loopback,
// link-local, unique-local and the old site-local of IPv6), after the IPv4 address inside an IPv6 one (mapped or compatible) is taken out. It is narrower than
// !isPublicIp on purpose: the documentation, carrier-grade NAT and multicast ranges are not "your network", and an address that is not an address is not private.
export function isPrivateIp(ip) {
  const kind = ipKind(ip)
  const priv4 = (a, b) => a === 10 || a === 127 || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
  if (kind === 4) {
    const [a, b] = String(ip).split('.').map(Number)
    return priv4(a, b)
  }
  if (kind !== 6) return false
  const g = groups(String(ip))
  if (!g) return false
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true // ::1
  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0) && (g[6] || g[7] > 1)) return priv4(g[6] >> 8, g[6] & 255) // ::ffff:a.b.c.d and ::a.b.c.d
  return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0
}

// canonicalHost reads the host of an absolute or protocol-relative URL the way the platform does, and gives it in one spelling: lower case, without the
// brackets of IPv6 and without the dot at the end of a name; an IPv4 address inside an IPv6 one comes out as the IPv4 address. "" when the value is not
// a URL with a host. This is what turns http://167772161/, http://012.0.0.1/ and http://[::ffff:a00:1]/ into 10.0.0.1.
export function canonicalHost(value) {
  const s = String(value).trim()
  const text = /^[a-z][a-z0-9+.-]*:/i.test(s) ? s : s.startsWith('//') ? 'http:' + s : ''
  if (!text) return ''
  let host
  try {
    host = new URL(text).hostname
  } catch {
    return ''
  }
  host = host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase()
  if (ipKind(host) === 6) {
    const g = groups(host)
    if (g && g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join('.')
  }
  return host
}

// isInternalHost says whether a host (as canonicalHost gives it) is the inside of a network: an address that is not public, or a name that only exists
// inside one. A name that is not an address and not one of those is NOT internal: from the text alone it cannot be known where it resolves to
// (that is what guardFetch checks, on the address the connection really goes to).
export function isInternalHost(host) {
  if (!host) return false
  if (host === 'localhost' || /\.(localhost|local|internal)$/.test(host)) return true
  return ipKind(host) !== 0 && !isPublicIp(host)
}
