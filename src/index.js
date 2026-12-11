```javascript
import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import { Telegraf, Markup } from 'telegraf';
import { createClient } from '@supabase/supabase-js';

// ANV VERSE API — existing ANV, Monetag and legacy USDT flows preserved.
// Loading optimization: cache ANV settings for 15 seconds.

const required = [
  'BOT_TOKEN',
  'ADMIN_ID',
  'APP_URL',
  'SUPABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY'
];

for (const key of required) {
  if (!process.env[key]) {
    throw new Error(`Missing environment variable: ${key}`);
  }
}

const cfg = {
  botToken: process.env.BOT_TOKEN,
  adminId: Number(process.env.ADMIN_ID),
  appUrl: process.env.APP_URL.replace(/\/$/, ''),
  targetChatId: process.env.TARGET_CHAT_ID || '@adseearn',
  targetChatUrl: process.env.TARGET_CHAT_URL || 'https://t.me/adseearn',
  minimumWithdrawal: 200000,
  joinReward: 50000,
  referralRate: 10,
  anvMinimumWithdrawal: 2000,
  anvIndicativeRate: 0.0005,
  anvSwapEnabled: true,
  anvSwapMicroUsdtPerCoin: 500,
  port: Number(process.env.PORT || 3000)
};

const monetag = {
  zoneId: process.env.MONETAG_ZONE_ID || '12354877',
  secret: process.env.MONETAG_POSTBACK_SECRET || '',
  reward: 10,
  dailyLimit: 5,
  enabled: process.env.MONETAG_ENABLED === 'true'
};

const adsEnabled = monetag.enabled && Boolean(monetag.secret);

if (!Number.isSafeInteger(cfg.adminId) || cfg.adminId <= 0) {
  throw new Error('ADMIN_ID must be your numeric Telegram user ID');
}

if (!Number.isInteger(cfg.port) || cfg.port <= 0) {
  throw new Error('PORT must be a valid port');
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  { auth: { persistSession: false } }
);

const bot = new Telegraf(cfg.botToken);
const app = express();
let botUsername = '';

const allowedOrigins = new Set([
  'https://weathered-mouse-5a1d.tasripsharia1030.workers.dev',
  'https://telegramadsbot.tasripsharia1030.workers.dev',
  'https://telegramadsbot-0oan.onrender.com'
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin) {
    if (!allowedOrigins.has(origin)) {
      return res.status(403).json({ error: 'Origin not allowed' });
    }

    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }

  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, X-Telegram-Init-Data'
  );
  res.setHeader('Access-Control-Max-Age', '86400');

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  next();
});

app.use(express.json({ limit: '100kb' }));
app.use(express.static('public'));

// Telegram Mini App authentication.
function verifyTelegramInitData(initData) {
  if (!initData || typeof initData !== 'string') return null;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash');

  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return null;

  params.delete('hash');

  const authDate = Number(params.get('auth_date'));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || authDate > now + 60 || now - authDate > 3600) {
    return null;
  }

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = crypto
    .createHmac('sha256', 'WebAppData')
    .update(cfg.botToken)
    .digest();

  const calculatedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  const a = Buffer.from(calculatedHash, 'hex');
  const b = Buffer.from(hash, 'hex');

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const user = JSON.parse(params.get('user') || '{}');

    return user.id && Number.isSafeInteger(Number(user.id))
      ? user
      : null;
  } catch {
    return null;
  }
}

function requireMiniApp(req, res, next) {
  const user = verifyTelegramInitData(
    req.headers['x-telegram-init-data']
  );

  if (!user) {
    return res.status(401).json({
      error: 'Telegram authentication failed'
    });
  }

  req.telegramUser = user;
  next();
}

function validBep20Address(address) {
  return /^0x[a-fA-F0-9]{40}$/.test(String(address || '').trim());
}

function validTonAddress(address) {
  const value = String(address || '').trim();

  return (
    /^-?\d+:[0-9a-fA-F]{64}$/.test(value) ||
    /^(?:EQ|UQ|kQ|0Q)[A-Za-z0-9_-]{46}$/.test(value)
  );
}

function isValidTelegramId(value) {
  return Number.isSafeInteger(Number(value)) && Number(value) > 0;
}

function escapeTelegramText(value) {
  return String(value ?? '').replace(
    /[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,
    ''
  );
}

// Loading optimization: cache settings briefly to avoid repeated Supabase reads.
const anvSettingCache = new Map();
const ANV_SETTING_CACHE_TTL = 15 * 1000;

async function getAnvSetting(key, fallback = 0) {
  const cached = anvSettingCache.get(key);

  if (cached && Date.now() - cached.time < ANV_SETTING_CACHE_TTL) {
    return cached.value;
  }

  const { data, error } = await supabase
    .from('anv_settings')
    .select('setting_value')
    .eq('setting_key', key)
    .maybeSingle();

  if (error) throw error;

  if (!data) {
    anvSettingCache.set(key, {
      value: fallback,
      time: Date.now()
    });
    return fallback;
  }

  const value = Number(data.setting_value);
  const result = Number.isFinite(value) ? value : fallback;

  anvSettingCache.set(key, {
    value: result,
    time: Date.now()
  });

  return result;
}

async function ensureAnvAccount(telegramId) {
  const { error } = await supabase
    .from('anv_accounts')
    .upsert(
      { telegram_id: telegramId },
      { onConflict: 'telegram_id', ignoreDuplicates: true }
    );

  if (error) throw error;
}

// User registration and one-time ANV referral reward.
async function saveUser(user, referralId = null) {
  const telegramId = Number(user.id);

  if (!isValidTelegramId(telegramId)) {
    throw new Error('Invalid Telegram user ID');
  }

  const { data: existing, error: existingError } = await supabase
    .from('users')
    .select('telegram_id, referred_by')
    .eq('telegram_id', telegramId)
    .maybeSingle();

  if (existingError) throw existingError;

  const validReferral =
    isValidTelegramId(referralId) &&
    Number(referralId) !== telegramId;

  const row = {
    telegram_id: telegramId,
    username: user.username || null,
    first_name: user.first_name || null
  };

  if (!existing && validReferral) {
    row.referred_by = Number(referralId);
  }

  const { error: upsertError } = await supabase
    .from('users')
    .upsert(row, {
      onConflict: 'telegram_id',
      ignoreDuplicates: true
    });

  if (upsertError) throw upsertError;

  const { error: updateError } = await supabase
    .from('users')
    .update({
      username: user.username || null,
      first_name: user.first_name || null
    })
    .eq('telegram_id', telegramId);

  if (updateError) throw updateError;

  let finalReferrer = existing?.referred_by || null;

  if (!finalReferrer && validReferral) {
    const { data: updatedReferral, error: referralError } = await supabase
      .from('users')
      .update({ referred_by: Number(referralId) })
      .eq('telegram_id', telegramId)
      .is('referred_by', null)
      .select('referred_by')
      .maybeSingle();

    if (referralError) throw referralError;

    if (updatedReferral?.referred_by) {
      finalReferrer = updatedReferral.referred_by;
    } else if (!existing) {
      finalReferrer = Number(referralId);
    }
  }

  await ensureAnvAccount(telegramId);

  if (
    finalReferrer &&
    isValidTelegramId(finalReferrer) &&
    Number(finalReferrer) !== telegramId
  ) {
    const { error } = await supabase.rpc('anv_credit_referral', {
      p_referrer_id: Number(finalReferrer),
      p_referred_id: telegramId
    });

    if (error) {
      console.error('ANV referral credit error:', error);
    }
  }
}

const adProviders = [
  {
    id: 'monetag',
    enabled: adsEnabled,
    configured: Boolean(monetag.secret)
  },
  { id: 'adsterra', enabled: false, configured: false },
  { id: 'propellerads', enabled: false, configured: false },
  { id: 'ad-maven', enabled: false, configured: false },
  { id: 'hilltopads', enabled: false, configured: false }
];

// Monetag secure session creation. Only explicit reward purposes are accepted.
app.post('/api/monetag/session', requireMiniApp, async (req, res) => {
  try {
    if (!adsEnabled) {
      return res.status(503).json({
        error: 'Rewarded ads are currently disabled.'
      });
    }

    const requestedPurpose = String(req.body?.purpose || 'reward');

    const purpose = [
      'start_mining',
      'collect_mining'
    ].includes(requestedPurpose)
      ? 'mining'
      : requestedPurpose;

    if (!['reward', 'popup_reward', 'mining'].includes(purpose)) {
      return res.status(400).json({ error: 'Invalid ad purpose.' });
    }

    const telegramId = Number(req.telegramUser.id);
    const ymid = `anv_${crypto.randomBytes(24).toString('hex')}`;
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

    const { error } = await supabase
      .from('monetag_ad_sessions')
      .insert({
        ymid,
        telegram_id: telegramId,
        zone_id: monetag.zoneId,
        purpose,
        expires_at: expiresAt
      });

    if (error) throw error;

    res.set('Cache-Control', 'no-store');

    return res.json({
      ok: true,
      ymid,
      purpose,
      expires_at: expiresAt
    });
  } catch (error) {
    console.error('Monetag session creation error:', {
      message: error?.message,
      code: error?.code,
      details: error?.details,
      hint: error?.hint
    });

    return res.status(500).json({
      error: 'Could not prepare a secure ad session.'
    });
  }
});
