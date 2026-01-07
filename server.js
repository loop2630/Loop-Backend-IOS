import 'dotenv/config'
import express from 'express'
import helmet from 'helmet'
import cors from 'cors'
import rateLimit from 'express-rate-limit'
import hpp from 'hpp'
import morgan from 'morgan'
import Joi from 'joi'
import axios from 'axios'
import { wrapper as axiosCookieJarSupport } from 'axios-cookiejar-support'
import { CookieJar } from 'cookiejar'
import { URLSearchParams } from 'url'

// Initialize axios with cookie jar support
axiosCookieJarSupport(axios)

const app = express()
const PORT = process.env.PORT || 8080

// Basic CORS policy: restrict to allowed origins if provided
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',').map(o => o.trim()).filter(Boolean)
const corsOptions = {
  origin: function (origin, callback) {
    if (!origin) return callback(null, true)
    if (allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
      return callback(null, true)
    }
    callback(new Error('Not allowed by CORS'))
  },
  methods: ['POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Accept'],
  credentials: false,
}

// Security middleware
app.use(helmet({
  contentSecurityPolicy: false,
  hsts: { maxAge: 15552000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'no-referrer' },
}))
app.use(hpp())
app.use(cors(corsOptions))
app.use(express.json({ limit: '10kb' }))

// Minimal request logging without bodies
if (process.env.NODE_ENV !== 'production') {
  app.use(morgan('combined'))
}

// Enforce HTTPS when behind a proxy (e.g., on Heroku/Render/Fly)
app.enable('trust proxy')
app.use((req, res, next) => {
  const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https'
  if (!isSecure) {
    return res.status(400).json({ error: 'HTTPS required' })
  }
  next()
})

// Basic rate limiter (IP-based)
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, please try again later.' },
})
app.use(limiter)

// Input validation schema
const loginSchema = Joi.object({
  username: Joi.string().min(1).max(128).required(),
  password: Joi.string().min(1).max(256).required(),
  district: Joi.string().min(1).max(128).required(),
}).required()

// Map district identifiers to Genesis login URLs
const districtUrlMap = {
  westwindsor: 'https://parents.ww-p.org/genesis/parents?gohome=true',
}

function resolveDistrictUrl(district) {
  const key = String(district).toLowerCase().replace(/[^a-z0-9-_]/g, '')
  const url = districtUrlMap[key]
  return url || null
}

// Helper: attempt login to Genesis and detect success
async function attemptGenesisLogin({ url, username, password }) {
  // Create a fresh cookie jar per request
  const jar = new CookieJar()

  // Step 1: GET landing page to obtain initial cookies
  const getResp = await axios.get(url, {
    jar,
    withCredentials: true,
    maxRedirects: 0,
    validateStatus: s => s >= 200 && s < 400,
    httpsAgent: undefined,
  })

  // Heuristically determine login action
  let loginAction = null
  const body = typeof getResp.data === 'string' ? getResp.data : ''
  const match = body.match(/action=["']([^"']*j_security_check[^"']*)["']/i) || body.match(/action=["']([^"']*login[^"']*)["']/i)
  if (match) {
    const action = match[1]
    try {
      const base = new URL(url)
      loginAction = new URL(action, base).toString()
    } catch {
      loginAction = null
    }
  }
  if (!loginAction) {
    // Fallback: common path
    const base = new URL(url)
    loginAction = new URL('/genesis/j_security_check', base).toString()
  }

  // Step 2: POST credentials as form-urlencoded
  const form = new URLSearchParams()
  form.append('j_username', username)
  form.append('j_password', password)

  let postResp = await axios.post(loginAction, form.toString(), {
    jar,
    withCredentials: true,
    maxRedirects: 0,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    validateStatus: s => s >= 200 && s < 400,
  })

  // Detect success via redirect or session cookie
  const setCookie = postResp.headers['set-cookie'] || []
  const hasSessionCookie = Array.isArray(setCookie) && setCookie.some(c => /JSESSIONID|SESSION|GENESIS/i.test(c))
  const isRedirect = postResp.status >= 300 && postResp.status < 400
  const location = postResp.headers.location || ''
  const redirectAwayFromLogin = isRedirect && !/j_security_check|login/i.test(location)

  if (hasSessionCookie && (isRedirect || postResp.status === 200)) {
    return { ok: true }
  }
  if (redirectAwayFromLogin) {
    return { ok: true }
  }

  // Optional second attempt with alternate field names
  if (!hasSessionCookie) {
    const altForm = new URLSearchParams()
    altForm.append('username', username)
    altForm.append('password', password)
    postResp = await axios.post(loginAction, altForm.toString(), {
      jar,
      withCredentials: true,
      maxRedirects: 0,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      validateStatus: s => s >= 200 && s < 400,
    })

    const setCookie2 = postResp.headers['set-cookie'] || []
    const hasSessionCookie2 = Array.isArray(setCookie2) && setCookie2.some(c => /JSESSIONID|SESSION|GENESIS/i.test(c))
    const isRedirect2 = postResp.status >= 300 && postResp.status < 400
    const location2 = postResp.headers.location || ''
    const redirectAwayFromLogin2 = isRedirect2 && !/j_security_check|login/i.test(location2)

    if (hasSessionCookie2 || redirectAwayFromLogin2) {
      return { ok: true }
    }
  }

  return { ok: false }
}

app.post('/login', async (req, res) => {
  const { error, value } = loginSchema.validate(req.body, { abortEarly: false, stripUnknown: true })
  if (error) {
    return res.status(400).json({ error: 'Invalid request', details: error.details.map(d => d.message) })
  }

  const { username, password, district } = value

  const targetUrl = resolveDistrictUrl(district)
  if (!targetUrl) {
    return res.status(400).json({ error: 'Unknown district' })
  }
  try {
    const parsed = new URL(targetUrl)
    if (parsed.protocol !== 'https:') {
      return res.status(400).json({ error: 'Insecure district URL' })
    }
  } catch {
    return res.status(400).json({ error: 'Invalid district URL' })
  }

  try {
    const result = await attemptGenesisLogin({ url: targetUrl, username, password })
    if (result.ok) {
      return res.status(200).json({ ok: true })
    }
    return res.status(401).json({ error: 'Invalid credentials' })
  } catch (e) {
    return res.status(400).json({ error: 'Login attempt failed' })
  }
})

app.get('/health', (req, res) => {
  res.json({ status: 'ok' })
})

app.use((req, res) => {
  res.status(404).json({ error: 'Not found' })
})

app.listen(PORT, () => {
  if (process.env.NODE_ENV !== 'test') {
    console.log(`Loop Academics login proxy listening on port ${PORT}`)
  }
})