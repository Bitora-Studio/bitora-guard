// Five detections that need no memory of the account: two about what ARRIVES (the internal header of Next.js, a Host that is not yours) and three
// about what the ANSWER says of itself (a redirect to somebody else's site, an answer made for one user that a cache may keep, a CORS answer that
// trusts any origin with credentials). Nothing here sends anything: it returns findings, and what is reported is the rule, the route template and
// the NAME of a header or parameter, never a value (the host of a redirect is the one exception: it is where the visitor was sent).
import { template } from './detect.js'

const HOST_ROUTES = ['/reset', '/forgot', '/password', '/magic', '/invite', '/verify', '/confirm', '/activate', '/signup', '/register']
const REDIRECT_PARAMS = new Set(['next', 'returnurl', 'return_url', 'returnto', 'return_to', 'redirect', 'redirect_to', 'redirect_uri', 'redirecturi', 'redirect_url', 'continue', 'callback', 'url', 'goto', 'dest', 'destination', 'target'])
const ACCOUNT_ROUTES = ['/api/', '/account', '/me', '/profile', '/settings', '/dashboard', '/user', '/orders', '/billing']
const STATIC_SUFFIX = /\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|avif)$/i
const ADMIN_SEGMENTS = ['admin', 'administrator', 'backoffice', 'manage', 'management', 'staff', 'superadmin']
const AUTH_SEGMENT = /(?:^|\/)(?:login|signin|sign-in|logout|auth|session|token|oauth|callback|password|forgot|health|status|ping)(?:\/|$)/i
const DAY = 86400000
const HOUR = 3600000

export const edgeDefaults = {
  // The internal header of Next.js (CVE-2025-29927): an outside request that carries it is trying to skip the middleware.
  next: { enabled: true, block: true },
  // Hosts that are yours (exact or *.example.com). The Host and X-Forwarded-Host of a request to a route that builds a link for an e-mail (reset,
  // magic link, invitation, verification) must be one of them. Empty: the check is off (it cannot know which are yours).
  host: { allowed: [], paths: HOST_ROUTES },
  // Redirects to another site that the visitor asked for in a parameter: allow lists the hosts you redirect to on purpose (a sign-in provider); a route is
  // reported only when it has sent visitors to minDestinations different hosts in a day (a sign-in has one destination, an open redirect has many).
  redirects: { allow: [], minDestinations: 2 },
  // Origins that may use your API with credentials, besides your own host.
  cors: { allowed: [] },
  // Routes (by prefix) whose answers are made for one user.
  cache: { paths: ACCOUNT_ROUTES },
  // true when your app sits behind a proxy that you trust to set X-Forwarded-Host (then a Host that differs from it is expected and is not mentioned).
  proxy: { trusted: false },
  // Routes that are for administrators: a path with one of these segments that answers 200 with data (JSON) to a request with no session is reported.
  admin: { segments: ADMIN_SEGMENTS },
}

export const hostOf = (v) => String(v || '').trim().toLowerCase().replace(/:\d+$/, '').replace(/^\[|\]$/g, '')

// exact or *.example.com
export function hostMatches(host, list) {
  const h = hostOf(host)
  return (list || []).some((x) => {
    let w = hostOf(x)
    if (String(x).includes('://')) {
      try {
        w = hostOf(new URL(x).hostname) // an origin (https://app.example.com) is accepted as well as a host
      } catch {
        /* keep it as it came */
      }
    }
    return w.startsWith('*.') ? h === w.slice(2) || h.endsWith(w.slice(1)) : h === w
  })
}

// A header of a Web Headers, of the plain object of Node (lowercase names, a string or a list) or of any object with get().
export function headerOf(headers, name) {
  if (!headers) return ''
  try {
    if (typeof headers.get === 'function') return String(headers.get(name) || '')
    const v = headers[name.toLowerCase()] ?? headers[name]
    return Array.isArray(v) ? v.join(', ') : String(v || '')
  } catch {
    return ''
  }
}

export function createEdge(o, now = () => Date.now()) {
  const quiet = new Map()
  const once = (key, ms) => {
    const t = now()
    const until = quiet.get(key)
    if (until && until > t) return false
    quiet.set(key, t + ms)
    if (quiet.size > 20000) for (const [k, u] of quiet) if (u < t) quiet.delete(k)
    return true
  }
  const destinations = new Map() // route|param -> { day, hosts }
  const distinctToday = (key, host) => {
    const day = Math.floor(now() / DAY)
    let e = destinations.get(key)
    if (!e || e.day !== day) {
      e = { day, hosts: new Set() }
      destinations.set(key, e)
      if (destinations.size > 5000) for (const [k, v] of destinations) if (v.day !== day) destinations.delete(k)
    }
    if (e.hosts.size < 50) e.hosts.add(host)
    return e.hosts.size
  }
  const finding = (rule, path, extra = {}) => ({ rule, ip: '', path, count: 1, windowSec: 0, points: 0, ...extra })

  // What arrives. r comes from describe().
  function request(r) {
    const out = []
    const h = o.host
    if (h?.allowed?.length && (h.paths || HOST_ROUTES).some((x) => r.path.toLowerCase().includes(x))) {
      const tpl = template(r.path).template
      for (const [name, value] of [['host', r.host], ['x-forwarded-host', r.forwardedHost]]) {
        if (value && !hostMatches(value, h.allowed) && once('host|' + tpl + '|' + name, HOUR)) out.push(finding('host_untrusted', tpl, { param: name }))
      }
    }
    // A forwarded host that is not the host of the request, with no proxy declared as trusted: the app may be building links from it. Only the name of
    // the header is reported, once a day per route, as information.
    if (!o.proxy?.trusted) {
      const tpl = template(r.path).template
      for (const [name, value] of [['x-forwarded-host', r.forwardedHost], ['x-host', r.xHost]]) {
        if (value && r.host && hostOf(value) !== hostOf(r.host) && once('fwd|' + tpl + '|' + name, DAY)) out.push(finding('forwarded_host_untrusted', tpl, { param: name }))
      }
    }
    return out
  }

  // What the answer says of itself. r comes from describe(); headers are the ones of the answer.
  function response(r, status, headers) {
    const out = []
    if (!status || !headers) return out
    const tpl = template(r.path).template
    const own = hostOf(r.host)
    const ct = headerOf(headers, 'content-type').toLowerCase()

    // An open redirect: a 3xx to another site, and the address it goes to is the value of a parameter that asks for a redirect.
    const loc = headerOf(headers, 'location')
    if (status >= 300 && status < 400 && loc) {
      let dest = ''
      try {
        if (/^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(loc)) dest = hostOf(new URL(loc, 'https://self.invalid').hostname)
      } catch {
        dest = ''
      }
      if (dest && dest !== own && !hostMatches(dest, [...(o.redirects?.allow || []), ...(o.host?.allowed || [])])) {
        let params = null
        try {
          params = new URLSearchParams(r.search || '')
        } catch {
          params = null
        }
        for (const [name, value] of params || []) {
          if (!REDIRECT_PARAMS.has(name.toLowerCase())) continue
          let decoded = value
          try {
            decoded = decodeURIComponent(value)
          } catch {
            /* keep it as it came */
          }
          if (!decoded.toLowerCase().includes(dest)) continue
          const n = distinctToday('redir|' + tpl + '|' + name.toLowerCase(), dest)
          if (n >= (o.redirects?.minDestinations || 2) && once('redir|' + tpl + '|' + name.toLowerCase() + '|' + dest, DAY)) out.push(finding('open_redirect', tpl, { param: name.toLowerCase(), host: dest }))
          break
        }
      }
    }

    // An answer made for a user that a shared cache may keep: it was asked for with a session or a credential, it is a page or data, and nothing says private.
    const cc = headerOf(headers, 'cache-control').toLowerCase()
    const generated = ct.includes('html') || ct.includes('json')
    const accountRoute = (o.cache?.paths || ACCOUNT_ROUTES).some((p) => r.path.toLowerCase().startsWith(p))
    if (r.authed && status === 200 && generated && accountRoute && !cc.includes('private') && !cc.includes('no-store') && once('cache|' + tpl, DAY)) {
      out.push(finding('auth_response_cacheable', tpl))
    }
    // A path that ends like a static file but is a page or data made for the user: a cache that goes by the extension keeps it (web cache deception).
    if (r.authed && status === 200 && generated && STATIC_SUFFIX.test(r.path) && once('suffix|' + tpl, DAY)) {
      out.push(finding('static_suffix_dynamic', tpl))
    }

    // An administrator route that gives data to a request with no session. Only JSON counts: a page (HTML) at /admin is the shell of a single-page app
    // that checks the session in the browser, and that is not what this is about.
    const segs = (o.admin?.segments || ADMIN_SEGMENTS).map((s) => s.toLowerCase())
    const parts = r.path.toLowerCase().split('/').filter(Boolean)
    if (!r.authed && status === 200 && ct.includes('json') && parts.some((p) => segs.includes(p)) && !AUTH_SEGMENT.test(r.path) && once('admin|' + tpl, DAY)) {
      out.push(finding('admin_no_auth', tpl))
    }

    // CORS: the answer trusts the origin that asked, with credentials, and that origin is not yours.
    const acao = headerOf(headers, 'access-control-allow-origin')
    const acac = headerOf(headers, 'access-control-allow-credentials').toLowerCase()
    if (acao && acac === 'true' && r.origin && acao === r.origin) {
      let originHost = ''
      let isNull = r.origin === 'null'
      if (!isNull) {
        try {
          originHost = hostOf(new URL(r.origin).hostname)
        } catch {
          originHost = ''
        }
      }
      const yours = originHost && (originHost === own || hostMatches(originHost, o.cors?.allowed || []) || hostMatches(originHost, o.host?.allowed || []))
      if ((isNull || originHost) && !yours && once('cors|' + tpl + '|' + (isNull ? 'null' : 'origin'), DAY)) out.push(finding('cors_reflected_credentials', tpl, { param: isNull ? 'null' : 'origin' }))
    }
    return out
  }

  return { request, response }
}
