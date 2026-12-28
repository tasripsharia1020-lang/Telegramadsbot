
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
  minimumWithdrawal: 10000, // First approved withdrawal threshold: $0.01
  joinReward: 20000, // 20 ANV for the Telegram group join task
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
  reward: 5,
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
  'https://anvverse-app.pages.dev',
  'https://telegramadsbot.tasripsharia1030.workers.dev',
  'https://weathered-mouse-5a1d.tasripsharia1030.workers.dev',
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

  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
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

// Maintenance mode is stored in the existing anv_settings table.
// A short cache avoids adding a Supabase read to every API request.
let maintenanceModeCache = { value: false, time: 0 };
const MAINTENANCE_CACHE_TTL = 3000;

async function getMaintenanceMode(force = false) {
  if (!force && Date.now() - maintenanceModeCache.time < MAINTENANCE_CACHE_TTL) {
    return maintenanceModeCache.value;
  }
  const { data, error } = await supabase
    .from('anv_settings')
    .select('setting_value')
    .eq('setting_key', 'maintenance_mode')
    .maybeSingle();
  if (error) throw error;
  const value = String(data?.setting_value ?? '0').trim().toLowerCase();
  maintenanceModeCache = {
    value: ['1', 'true', 'on', 'yes'].includes(value),
    time: Date.now()
  };
  return maintenanceModeCache.value;
}

async function requireMiniApp(req, res, next) {
  const user = verifyTelegramInitData(
    req.headers['x-telegram-init-data']
  );

  if (!user) {
    return res.status(401).json({
      error: 'Telegram authentication failed'
    });
  }

  req.telegramUser = user;

  // The configured ADMIN_ID always bypasses maintenance mode.
  if (Number(user.id) !== cfg.adminId) {
    try {
      if (await getMaintenanceMode()) {
        res.set('Cache-Control', 'no-store');
        return res.status(503).json({
          maintenance: true,
          error: 'ANV VERSE is under maintenance. Please check back soon.'
        });
      }
    } catch (error) {
      console.error('Maintenance status check failed:', error);
      return res.status(503).json({
        maintenance: true,
        error: 'ANV VERSE is temporarily unavailable. Please try again soon.'
      });
    }
  }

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

    const requestedPurpose = String(req.body?.purpose || 'reward').trim();

    // Keep mining-start sessions distinct: Monetag postbacks must verify the
    // impression in monetag_mining_start_events before the start RPC can run.
    const purpose = requestedPurpose === 'collect_mining'
      ? 'mining'
      : requestedPurpose;

    if (!['reward', 'mining', 'mining_start'].includes(purpose)) {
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
      hint: error?.hint,
      requested_purpose: String(req.body?.purpose || 'reward')
    });

    return res.status(500).json({
      error: 'Could not prepare a secure ad session.'
    });
  }
});

// One no-reward app-open ad reservation per Telegram user per Bangladesh calendar day.
// Users registered before this rollout are treated as existing users and are NOT
// subjected to the one-time first-open skip. Only users registered after rollout
// skip their first-ever app open; their second open that day can show an ad.
const MONETAG_DAILY_OPEN_ROLLOUT_AT = '2026-12-16T00:25:14Z';

app.post('/api/monetag/daily-open', requireMiniApp, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');

    if (!monetag.enabled) {
      return res.json({ show: false, reason: 'disabled' });
    }

    const telegramId = Number(req.telegramUser.id);

    // Use Bangladesh local date so the daily slot resets at Bangladesh midnight.
    const dhakaDateParts = new Intl.DateTimeFormat('en-CA', {
      timeZone: 'Asia/Dhaka',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit'
    }).formatToParts(new Date());
    const dhakaDate = Object.fromEntries(dhakaDateParts.map(part => [part.type, part.value]));
    const adDate = `${dhakaDate.year}-${dhakaDate.month}-${dhakaDate.day}`;

    // Check the account creation date to distinguish legacy users from users
    // who joined after this daily-open rule was introduced.
    const { data: account, error: accountError } = await supabase
      .from('users')
      .select('created_at')
      .eq('telegram_id', telegramId)
      .maybeSingle();

    if (accountError) throw accountError;

    const isNewUserAfterRollout = Boolean(
      account?.created_at &&
      new Date(account.created_at).getTime() >= new Date(MONETAG_DAILY_OPEN_ROLLOUT_AT).getTime()
    );

    if (isNewUserAfterRollout) {
      const { error: firstOpenError } = await supabase
        .from('monetag_first_open_events')
        .insert({ telegram_id: telegramId });

      if (!firstOpenError) {
        return res.json({ show: false, reason: 'first_open_skipped' });
      }

      if (firstOpenError.code !== '23505') throw firstOpenError;
    }

    // Existing users go straight to the daily slot. New users reach this point
    // after their one-time first-open skip (or on all later app opens).
    const { error } = await supabase
      .from('monetag_daily_open_events')
      .insert({
        telegram_id: telegramId,
        ad_date: adDate
      });

    if (error?.code === '23505') {
      return res.json({ show: false, reason: 'already_shown' });
    }

    if (error) throw error;

    return res.json({
      show: true,
      reward: 0
    });
  } catch (error) {
    console.error('Daily Monetag ad reservation error:', error);

    return res.status(500).json({
      show: false,
      error: 'Could not reserve daily ad.'
    });
  }
});

// Monetag postback.
// Automatic In-App Interstitial callbacks use request_var=auto.
// They must be acknowledged separately and must NEVER credit ANV.
app.get('/api/monetag/postback', async (req, res) => {
  try {
    if (!monetag.secret) {
      return res.status(503).send('Postback not configured');
    }

    const supplied = Buffer.from(String(req.query.secret || ''));
    const expected = Buffer.from(monetag.secret);

    if (
      supplied.length !== expected.length ||
      !crypto.timingSafeEqual(supplied, expected)
    ) {
      return res.sendStatus(401);
    }

    const {
      ymid,
      zone_id,
      sub_zone_id,
      event_type,
      reward_event_type,
      estimated_price,
      request_var
    } = req.query;

    // No-reward automatic In-App Interstitial postback.
    // Monetag sends request_var=auto for this format.
    // Do not require a rewarded-ad ymid session here.
    if (String(request_var || '') === 'auto') {
      if (String(zone_id || '') !== monetag.zoneId) {
        return res.status(200).send('IGNORED_AUTO_ZONE');
      }

      if (String(event_type || '') !== 'impression') {
        return res.status(200).send('IGNORED_AUTO_EVENT');
      }

      console.log('MONETAG AUTO IN-APP IMPRESSION:', {
        zone_id: String(zone_id),
        sub_zone_id: String(sub_zone_id || ''),
        event_type: String(event_type),
        reward_event_type: String(reward_event_type || ''),
        estimated_price: String(estimated_price || '')
      });

      // Acknowledge the callback. This event has no ANV reward.
      return res.status(200).send('OK_AUTO_NO_REWARD');
    }

    // Validate the Monetag zone and our server-generated session ID first.
    // Mining-start impressions may be non_valued: they can start mining but
    // must never credit ANV. Other ad purposes remain valued-only below.
    if (
      String(zone_id || '') !== monetag.zoneId ||
      !/^anv_[a-f0-9]{48}$/.test(String(ymid || ''))
    ) {
      return res.status(200).send('IGNORED');
    }

    const { data: session, error: sessionError } = await supabase
      .from('monetag_ad_sessions')
      .select('telegram_id, purpose')
      .eq('ymid', String(ymid))
      .eq('zone_id', monetag.zoneId)
      .gt('expires_at', new Date().toISOString())
      .is('consumed_at', null)
      .maybeSingle();

    if (sessionError) {
      console.error('Monetag session lookup error:', sessionError);
      return res.sendStatus(500);
    }

    if (!session?.telegram_id) {
      return res.status(200).send('INVALID_SESSION');
    }

    const eventType = String(event_type || '');

    if (
      (session.purpose === 'reward' || !session.purpose) &&
      eventType !== 'impression'
    ) {
      return res.status(200).send('IGNORED_REWARDED_EVENT');
    }

    if (session.purpose === 'mining_start') {
      // START MINING is allowed only after Monetag confirms a VALUED impression.
      // A non_valued impression must never create a consumable start-verification row.
      if (
        eventType !== 'impression' ||
        String(reward_event_type || '') !== 'valued'
      ) {
        return res.status(200).send('IGNORED_NON_VALUED_MINING_START');
      }

      const { error: startAdError } = await supabase
        .from('monetag_mining_start_events')
        .insert({
          ymid: String(ymid),
          telegram_id: Number(session.telegram_id)
        });

      if (startAdError?.code === '23505') {
        return res.status(200).send('DUPLICATE');
      }
      if (startAdError) {
        console.error('Monetag mining-start verification insert error:', startAdError);
        return res.sendStatus(500);
      }

      return res.status(200).send('OK_MINING_START_VALUED');
    }

    // Every reward-bearing or mining-claim ad still requires Monetag valued.
    if (String(reward_event_type || '') !== 'valued') {
      return res.status(200).send('IGNORED_NON_VALUED_REWARD');
    }

    const price = Number(estimated_price ?? 0);
    if (!Number.isFinite(price) || price < 0) {
      return res.status(200).send('INVALID_PRICE');
    }

    if (session.purpose === 'mining') {
      if (eventType !== 'impression') {
        return res.status(200).send('IGNORED_MINING_EVENT');
      }

      const { data, error } = await supabase.rpc(
        'anv_record_monetag_mining_ad',
        {
          p_ymid: String(ymid),
          p_telegram_id: Number(session.telegram_id),
          p_zone_id: String(zone_id),
          p_sub_zone_id: String(sub_zone_id || ''),
          p_event_type: String(event_type),
          p_reward_event_type: String(reward_event_type)
        }
      );

      if (error) {
        console.error('Monetag mining verification RPC error:', error);
        return res.sendStatus(500);
      }

      if (!data || data.ok !== true) {
        return res.status(200).send(
          data?.reason === 'duplicate'
            ? 'DUPLICATE'
            : 'MINING_AD_NOT_VERIFIED'
        );
      }

      console.log('MONETAG MINING AD VERIFIED:', {
        telegram_id: session.telegram_id,
        mining_session_id: data.mining_session_id
      });

      return res.status(200).send('OK');
    }

    // Only Rewarded Interstitial sessions can credit task ANV.
    // Rewarded Popup is deliberately disabled.
    const rpcName =
      session.purpose === 'reward' || !session.purpose
        ? 'anv_credit_monetag_reward'
        : null;

    if (!rpcName) {
      return res.status(200).send('UNSUPPORTED_PURPOSE');
    }

    const rpcArgs = {
      p_ymid: String(ymid),
      p_telegram_id: Number(session.telegram_id),
      p_zone_id: String(zone_id),
      p_sub_zone_id: String(sub_zone_id || ''),
      p_event_type: String(event_type),
      p_reward_event_type: String(reward_event_type),
      p_estimated_price: price
    };

    const { data, error } = await supabase.rpc(rpcName, rpcArgs);

    if (error) {
      console.error('Monetag reward RPC error:', error);
      return res.sendStatus(500);
    }

    if (!data || data.ok !== true) {
      return res.status(200).send(
        data?.reason === 'duplicate'
          ? 'DUPLICATE'
          : data?.reason === 'daily_limit'
            ? 'DAILY_LIMIT'
            : 'REWARD_NOT_CREDITED'
      );
    }

    console.log('MONETAG REWARD CREDITED:', {
      telegram_id: session.telegram_id,
      reward: data.reward,
      event_id: data.event_id
    });

    return res.status(200).send('OK');
  } catch (error) {
    console.error('Monetag postback error:', error);
    return res.sendStatus(500);
  }
});


// Admin-created Special Tasks. Admin can add unlimited tasks; users can claim each task once every 12 hours.
function requireAdmin(req, res, next) {
  if (Number(req.telegramUser?.id) !== cfg.adminId) return res.status(403).json({ error: 'Admin access only.' });
  next();
}

// Admin-only maintenance controls. Uses the existing anv_settings table.
app.get('/api/admin/maintenance', requireMiniApp, requireAdmin, async (req, res) => {
  try {
    const enabled = await getMaintenanceMode(true);
    res.set('Cache-Control', 'no-store');
    return res.json({ enabled });
  } catch (error) {
    console.error('Maintenance status load error:', error);
    return res.status(500).json({ error: 'Could not load maintenance status.' });
  }
});

app.post('/api/admin/maintenance', requireMiniApp, requireAdmin, async (req, res) => {
  try {
    const enabled = req.body?.enabled === true;
    const { error } = await supabase
      .from('anv_settings')
      .upsert(
        { setting_key: 'maintenance_mode', setting_value: enabled ? '1' : '0' },
        { onConflict: 'setting_key' }
      );
    if (error) throw error;
    maintenanceModeCache = { value: enabled, time: Date.now() };
    res.set('Cache-Control', 'no-store');
    return res.json({ ok: true, enabled });
  } catch (error) {
    console.error('Maintenance mode update error:', error);
    return res.status(500).json({ error: 'Could not update maintenance mode.' });
  }
});

app.get('/api/special-tasks', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);
    const [{ data: tasks, error: taskError }, { data: claims, error: claimError }] = await Promise.all([
      supabase.from('anv_special_tasks').select('id,title,task_type,task_url,icon_url,reward_anv,created_at').eq('status', 'active').order('created_at', { ascending: false }).limit(200),
      supabase.from('anv_special_task_claims').select('task_id,claimed_at').eq('telegram_id', telegramId).order('claimed_at', { ascending: false })
    ]);
    if (taskError) throw taskError;
    if (claimError) throw claimError;
    const latestClaim = new Map();
    for (const claim of (claims || [])) {
      const id = Number(claim.task_id);
      if (!latestClaim.has(id)) latestClaim.set(id, new Date(claim.claimed_at).getTime());
    }
    const cooldownMs = 12 * 60 * 60 * 1000;
    const now = Date.now();
    const taskStates = (tasks || []).map(task => {
      const lastClaim = latestClaim.get(Number(task.id));
      const claimed = Number.isFinite(lastClaim);
      const availableAt = claimed ? lastClaim + cooldownMs : null;
      return { ...task, claimed: Boolean(claimed && availableAt > now), available_at: claimed ? new Date(availableAt).toISOString() : null };
    });
    res.set('Cache-Control', 'no-store');
    return res.json({ tasks: taskStates, is_admin: telegramId === cfg.adminId });
  } catch (error) {
    console.error('Special task list error:', error);
    return res.status(500).json({ error: 'Could not load Special Tasks.' });
  }
});

app.get('/api/special-tasks/admin', requireMiniApp, requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from('anv_special_tasks').select('id,title,task_type,task_url,icon_url,reward_anv,created_at').order('created_at', { ascending: false }).limit(200);
    if (error) throw error;
    res.set('Cache-Control', 'no-store');
    return res.json({ tasks: data || [] });
  } catch (error) {
    console.error('Admin special task list error:', error);
    return res.status(500).json({ error: 'Could not load your created tasks.' });
  }
});

app.post('/api/special-tasks', requireMiniApp, requireAdmin, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const taskType = String(req.body?.task_type || 'website');
    const rawUrl = String(req.body?.url || '').trim();
    const reward = Number(req.body?.reward_anv);
    let parsedUrl;
    try { parsedUrl = new URL(rawUrl); } catch { parsedUrl = null; }
    if (title.length < 2 || title.length > 100) return res.status(400).json({ error: 'Task title must be 2–100 characters.' });
    if (!['website', 'join_channel', 'join_group', 'react_post', 'bot_promo'].includes(taskType)) return res.status(400).json({ error: 'Invalid task type.' });
    if (!parsedUrl || !['http:', 'https:'].includes(parsedUrl.protocol)) return res.status(400).json({ error: 'Enter a valid HTTP or HTTPS task link.' });
    const rawIconUrl = String(req.body?.icon_url || '').trim();
    let parsedIconUrl = null;
    if (taskType === 'bot_promo' && rawIconUrl) {
      try { parsedIconUrl = new URL(rawIconUrl); } catch { parsedIconUrl = null; }
      if (!parsedIconUrl || !['http:', 'https:'].includes(parsedIconUrl.protocol)) return res.status(400).json({ error: 'Enter a valid bot logo image URL.' });
    }
    if (!Number.isSafeInteger(reward) || reward < 1 || reward > 1000000000) return res.status(400).json({ error: 'Reward must be a whole number between 1 and 1,000,000,000 ANV.' });
    let chatId = null;
    if (taskType === 'join_group' || taskType === 'join_channel') {
      const isTelegramHost = ['t.me', 'www.t.me', 'telegram.me', 'www.telegram.me'].includes(parsedUrl.hostname.toLowerCase());
      const pathParts = parsedUrl.pathname.split('/').filter(Boolean);
      const firstPath = pathParts[0] || '';
      const isInviteLink = firstPath.startsWith('+') || firstPath.toLowerCase() === 'joinchat';
      const suppliedChatId = String(req.body?.chat_id || '').trim();
      const expectedType = taskType === 'join_group' ? ['group', 'supergroup'] : ['channel'];

      if (!isTelegramHost) {
        return res.status(400).json({ error: 'Enter a valid Telegram group or channel link.' });
      }

      let lookup;
      if (isInviteLink) {
        if (!/^-100\d+$/.test(suppliedChatId) && !/^-?\d+$/.test(suppliedChatId)) {
          return res.status(400).json({ error: 'Private invite links need the Telegram Chat ID. Add the bot to the group/channel, then enter its Chat ID before creating the task.' });
        }
        lookup = suppliedChatId;
      } else {
        if (!/^[A-Za-z0-9_]{5,32}$/.test(firstPath)) {
          return res.status(400).json({ error: 'Enter a valid public Telegram group or channel username link.' });
        }
        lookup = `@${firstPath}`;
      }

      let targetChat;
      try {
        targetChat = await bot.telegram.getChat(lookup);
      } catch (telegramError) {
        console.error('Telegram task chat lookup failed:', telegramError?.description || telegramError?.message);
        return res.status(400).json({ error: isInviteLink
          ? 'Could not find this private Telegram chat by Chat ID. Check the ID and make sure the bot has been added.'
          : 'Could not find this public Telegram chat. Check the link and make sure the bot has been added.' });
      }

      if (!expectedType.includes(targetChat.type)) {
        return res.status(400).json({ error: taskType === 'join_group'
          ? 'The supplied Telegram link/Chat ID is not a group.'
          : 'The supplied Telegram link/Chat ID is not a channel.' });
      }

      try {
        const botInfo = await bot.telegram.getMe();
        const botMember = await bot.telegram.getChatMember(targetChat.id, botInfo.id);
        if (!['administrator', 'creator'].includes(botMember.status)) {
          return res.status(400).json({ error: `Please add the bot as an administrator to this Telegram ${taskType === 'join_group' ? 'group' : 'channel'} before creating the task.` });
        }
      } catch (telegramError) {
        console.error('Telegram task bot-admin check failed:', telegramError?.description || telegramError?.message);
        return res.status(400).json({ error: `Could not verify bot admin access. Add the bot as an administrator to the Telegram ${taskType === 'join_group' ? 'group' : 'channel'}, then try again.` });
      }

      chatId = targetChat.id;
    }

    const { data, error } = await supabase.from('anv_special_tasks').insert({
      title, task_type: taskType, task_url: parsedUrl.href, chat_id: chatId,
      icon_url: parsedIconUrl?.href || null,
      reward_anv: reward, created_by: Number(req.telegramUser.id), status: 'active'
    }).select('id,title,task_type,task_url,chat_id,icon_url,reward_anv,status').single();
    if (error) throw error;
    return res.json({ ok: true, task: data });
  } catch (error) {
    console.error('Create Special Task error:', error);
    return res.status(500).json({ error: 'Could not create Special Task. Check the SQL setup.' });
  }
});

// Click -> wait two seconds in the app -> claim. Telegram join tasks are verified against the saved chat ID.
app.post('/api/special-tasks/:id/claim', requireMiniApp, async (req, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isSafeInteger(taskId) || taskId <= 0) return res.status(400).json({ error: 'Invalid task.' });
    const { data: task, error: taskError } = await supabase.from('anv_special_tasks').select('id,title,reward_anv,task_type,task_url,chat_id').eq('id', taskId).eq('status', 'active').maybeSingle();
    if (taskError) throw taskError;
    if (!task) return res.status(404).json({ error: 'This task is no longer available.' });

    // A user must currently be a member of every admin-created group/channel task.
    // Legacy public-link tasks are repaired automatically when their chat_id is empty.
    // Previously credited rewards are never reversed if the user later leaves.
    if (task.task_type === 'join_group' || task.task_type === 'join_channel') {
      let verifiedChatId = task.chat_id;
      if (!verifiedChatId) {
        try {
          const taskUrl = new URL(String(task.task_url || ''));
          const telegramHosts = ['t.me', 'www.t.me', 'telegram.me', 'www.telegram.me'];
          const username = taskUrl.pathname.split('/').filter(Boolean)[0] || '';
          if (!telegramHosts.includes(taskUrl.hostname.toLowerCase()) || !/^[A-Za-z0-9_]{5,32}$/.test(username)) {
            return res.status(409).json({ error: 'This task needs a public Telegram group/channel link. Ask the task administrator to update the task link.' });
          }
          const targetChat = await bot.telegram.getChat(`@${username}`);
          const expectedTypes = task.task_type === 'join_group' ? ['group', 'supergroup'] : ['channel'];
          if (!expectedTypes.includes(targetChat.type)) {
            return res.status(409).json({ error: task.task_type === 'join_group' ? 'This task link is not a Telegram group.' : 'This task link is not a Telegram channel.' });
          }
          const botInfo = await bot.telegram.getMe();
          const botMember = await bot.telegram.getChatMember(targetChat.id, botInfo.id);
          if (!['administrator', 'creator'].includes(botMember.status)) {
            return res.status(409).json({ error: `The bot is not an administrator in this Telegram ${task.task_type === 'join_group' ? 'group' : 'channel'}. Ask the task administrator to add the bot as an administrator.` });
          }
          verifiedChatId = targetChat.id;
          const { error: saveChatError } = await supabase.from('anv_special_tasks').update({ chat_id: verifiedChatId }).eq('id', taskId).is('chat_id', null);
          if (saveChatError) throw saveChatError;
        } catch (resolveError) {
          if (resolveError?.statusCode) throw resolveError;
          console.error('Legacy Telegram task chat ID recovery failed:', resolveError?.description || resolveError?.message);
          return res.status(409).json({ error: 'Could not identify this public Telegram group/channel. Check that the link is public and the bot is an administrator.' });
        }
      }
      try {
        const member = await bot.telegram.getChatMember(verifiedChatId, Number(req.telegramUser.id));
        const isMember =
          ['creator', 'administrator', 'member'].includes(member.status) ||
          (member.status === 'restricted' && member.is_member === true);
        if (!isMember) {
          return res.status(403).json({ error: 'Not joined — Reward denied.' });
        }
      } catch (telegramError) {
        const description = String(telegramError?.description || telegramError?.message || '').toLowerCase();
        if (
          description.includes('user not found') ||
          description.includes('not a member') ||
          description.includes('chat member not found') ||
          description.includes('user_id_invalid')
        ) {
          return res.status(403).json({ error: 'Not joined — Reward denied.' });
        }
        console.error('Telegram chat membership verification failed:', telegramError?.description || telegramError?.message);
        return res.status(502).json({ error: 'Could not verify Telegram membership right now. Please try again.' });
      }
    }

    const { data, error } = await supabase.rpc('anv_claim_special_task', { p_task_id: taskId, p_telegram_id: Number(req.telegramUser.id) });
    if (error) throw error;
    if (!data?.ok) {
      if (data?.error === 'cooldown') {
        return res.status(429).json({ error: 'You can claim this task again after 12 hours.', available_at: data.available_at || null });
      }
      const message = data?.error === 'already_claimed' ? 'You have already claimed this task.' : 'This task is no longer available.';
      return res.status(data?.error === 'already_claimed' ? 409 : 404).json({ error: message });
    }
    res.set('Cache-Control', 'no-store');
    return res.json({ ok: true, reward: Number(data.reward || task.reward_anv), task_id: taskId, next_available_at: data.next_available_at || null });
  } catch (error) {
    console.error('Special task claim error:', error);
    return res.status(500).json({ error: 'Could not claim this task.' });
  }
});

// Cancel means remove the task completely; no Enable/Disable switch.
app.delete('/api/special-tasks/:id', requireMiniApp, requireAdmin, async (req, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isSafeInteger(taskId) || taskId <= 0) return res.status(400).json({ error: 'Invalid task.' });
    const { error } = await supabase.from('anv_special_tasks').delete().eq('id', taskId);
    if (error) throw error;
    return res.json({ ok: true, deleted: taskId });
  } catch (error) {
    console.error('Special task cancel error:', error);
    return res.status(500).json({ error: 'Could not cancel task. Apply the Special Tasks SQL update first.' });
  }
});

// Sponsor tasks: prepaid views, unique clicks and atomic ANV rewards/refunds.
app.get('/api/sponsor/tasks', requireMiniApp, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');
    const telegramId = Number(req.telegramUser.id);
    const [{ data, error }, { data: completed, error: completedError }] = await Promise.all([
      supabase.from('sponsor_tasks')
        .select('id,owner_telegram_id,title,target_url,total_views,completed_views,cost_per_view,total_cost,status,created_at')
        .eq('status', 'active').order('created_at', { ascending: true }).limit(100),
      supabase.from('sponsor_task_user_claims').select('task_id').eq('telegram_id', telegramId)
    ]);
    if (error) throw error;
    if (completedError) throw completedError;
    const completedIds = new Set((completed || []).map(x => Number(x.task_id)));
    return res.json({ tasks: (data || [])
      .filter(t => Number(t.completed_views) < Number(t.total_views))
      .filter(t => Number(t.owner_telegram_id) === telegramId || !completedIds.has(Number(t.id)))
      .map(t => ({ ...t, is_owner: Number(t.owner_telegram_id) === telegramId })) });
  } catch (error) {
    console.error('Sponsor task list error:', error);
    return res.status(500).json({ error: 'Could not load sponsor tasks.' });
  }
});

app.get('/api/sponsor/my-tasks', requireMiniApp, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');
    const { data, error } = await supabase
      .from('sponsor_tasks')
      .select('id,title,target_url,total_views,completed_views,cost_per_view,total_cost,status,created_at')
      .eq('owner_telegram_id', Number(req.telegramUser.id))
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw error;
    return res.json({ tasks: data || [] });
  } catch (error) {
    console.error('My sponsor tasks error:', error);
    return res.status(500).json({ error: 'Could not load your sponsor tasks.' });
  }
});

app.post('/api/sponsor/tasks', requireMiniApp, async (req, res) => {
  try {
    const title = String(req.body.title || '').trim();
    const rawUrl = String(req.body.url || '').trim();
    const views = Number(req.body.views);
    let parsedUrl;
    try { parsedUrl = new URL(rawUrl); } catch { parsedUrl = null; }
    if (title.length < 2 || title.length > 100) return res.status(400).json({ error: 'Task title must be 2–100 characters.' });
    if (!parsedUrl || !['http:', 'https:'].includes(parsedUrl.protocol)) return res.status(400).json({ error: 'Only valid HTTP or HTTPS links are allowed.' });
    if (!Number.isSafeInteger(views) || views < 100 || views > 1000000) return res.status(400).json({ error: 'Views must be between 100 and 1,000,000.' });
    const { data, error } = await supabase.rpc('sponsor_create_task', {
      p_owner: Number(req.telegramUser.id),
      p_title: title,
      p_url: parsedUrl.href,
      p_views: views
    });
    if (error) throw error;
    if (!data?.ok) {
      const messages = { balance: 'Not enough ANV balance.', invalid_views: 'Invalid view count.', invalid_url: 'Invalid sponsor link.', invalid_title: 'Invalid task title.' };
      return res.status(400).json({ error: messages[data?.reason] || 'Could not create sponsor task.' });
    }
    return res.json({ ok: true, task_id: data.task_id, total_cost: data.total_cost, task: data });
  } catch (error) {
    console.error('Create sponsor task error:', error);
    return res.status(500).json({ error: 'Could not create sponsor task.' });
  }
});

app.post('/api/sponsor/tasks/:id/click', requireMiniApp, async (req, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isSafeInteger(taskId) || taskId <= 0) return res.status(400).json({ error: 'Invalid task ID.' });
    const { data, error } = await supabase.rpc('sponsor_click_task', {
      p_task_id: taskId,
      p_viewer: Number(req.telegramUser.id)
    });
    if (error) throw error;
    if (!data?.ok) {
      const messages = { task_not_found: 'Sponsor task not found.', own_task: 'You cannot click your own task.', inactive: 'This task is no longer active.' };
      const status = data?.reason === 'own_task' ? 403 : data?.reason === 'inactive' ? 409 : 404;
      return res.status(status).json({ error: messages[data?.reason] || 'Could not complete sponsor task.' });
    }
    // Persist per-user completion so a rewarded sponsor task disappears from that user's feed.
    const viewerId = Number(req.telegramUser.id);
    const { error: claimSaveError } = await supabase.from('sponsor_task_user_claims').upsert({
      task_id: taskId, telegram_id: viewerId, claimed_at: new Date().toISOString()
    }, { onConflict: 'task_id,telegram_id', ignoreDuplicates: false });
    if (claimSaveError) {
      console.error('Sponsor task completion ledger error:', claimSaveError);
      return res.status(500).json({ error: 'Reward was processed, but task completion could not be saved. Please contact support with this message.' });
    }
    return res.json({ ok: true, claimed: true, counted: Boolean(data.counted), reward: Number(data.reward || 0), target_url: data.target_url, completed_views: data.completed_views, total_views: data.total_views, status: data.status });
  } catch (error) {
    console.error('Sponsor task click error:', error);
    return res.status(500).json({ error: 'Could not complete sponsor task.' });
  }
});

app.post('/api/sponsor/tasks/:id/cancel', requireMiniApp, async (req, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isSafeInteger(taskId) || taskId <= 0) return res.status(400).json({ error: 'Invalid task ID.' });
    const { data, error } = await supabase.rpc('sponsor_cancel_task', {
      p_owner: Number(req.telegramUser.id),
      p_task_id: taskId
    });
    if (error) throw error;
    if (!data?.ok) {
      const messages = { task_not_found: 'Sponsor task not found.', not_owner: 'This is not your task.', inactive: 'This task is not active.' };
      return res.status(400).json({ error: messages[data?.reason] || 'Could not cancel sponsor task.' });
    }
    return res.json({ ok: true, refund: Number(data.refund || 0), status: data.status });
  } catch (error) {
    console.error('Cancel sponsor task error:', error);
    return res.status(500).json({ error: 'Could not cancel sponsor task.' });
  }
});

app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'ANV Verse API' });
});

// Public app configuration.
app.get('/api/config', async (req, res) => {
  try {
    const [
      miningReward,
      miningHours,
      dailyReward,
      referralReward
    ] = await Promise.all([
      getAnvSetting('mining_reward', 10),
      getAnvSetting('mining_cycle_hours', 24),
      getAnvSetting('daily_checkin_reward', 0),
      getAnvSetting('referral_reward', 0)
    ]);

    res.set('Cache-Control', 'no-store');

    return res.json({
      app_name: 'ANV Verse',
      coin_name: 'ANV Coin',
      minimum_withdrawal: 10000,
      join_reward: cfg.joinReward,
      group_url: cfg.targetChatUrl,
      bot_username: botUsername,
      referral_rate: cfg.referralRate,
      withdrawal_method: 'USDT (BNB Smart Chain BEP20)',
      ads_enabled: adsEnabled,
      ad_networks: adProviders,
      anv_enabled: true,
      anv_mining_reward: miningReward,
      anv_mining_cycle_hours: miningHours,
      anv_daily_checkin_reward: dailyReward,
      anv_referral_reward: referralReward,
      anv_withdraw_enabled: true,
      anv_swap_enabled: cfg.anvSwapEnabled,
      anv_swap_rate: 2000,
      anv_minimum_withdrawal: cfg.anvMinimumWithdrawal,
      anv_indicative_usd_per_coin: cfg.anvIndicativeRate
    });
  } catch (error) {
    console.error('Config error:', error);
    return res.status(500).json({
      error: 'Could not load configuration'
    });
  }
});

// Rewarded-ad status, based on server postback records (UTC day).
app.get('/api/ads/status', requireMiniApp, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');

    if (!adsEnabled) {
      return res.json({
        enabled: false,
        watched: 0,
        reward_ads_watched: 0,
        daily_limit: monetag.dailyLimit,
        remaining: 0,
        next_reset_at: null,
        earned_24h: 0,
        popup_task_enabled: false,
        popup_task_claimed: false,
        popup_task_remaining: 0,
        message: 'Ads are currently unavailable.'
      });
    }

    const now = new Date();
    const dayStart = new Date(
      Date.UTC(
        now.getUTCFullYear(),
        now.getUTCMonth(),
        now.getUTCDate()
      )
    );
    const dayEnd = new Date(dayStart.getTime() + 86400000);

    const { count, error } = await supabase
      .from('monetag_reward_events')
      .select('id', { count: 'exact', head: true })
      .eq('telegram_id', req.telegramUser.id)
      .gte('created_at', dayStart.toISOString())
      .lt('created_at', dayEnd.toISOString());

    if (error) throw error;

    const watched = Number(count || 0);
    const remaining = Math.max(0, monetag.dailyLimit - watched);

    const { data: popupEvent, error: popupError } = await supabase
      .from('monetag_popup_task_events')
      .select('id')
      .eq('telegram_id', req.telegramUser.id)
      .eq('ad_date', dayStart.toISOString().slice(0, 10))
      .maybeSingle();

    if (popupError) throw popupError;

    return res.json({
      enabled: remaining > 0,
      watched,
      reward_ads_watched: watched,
      daily_limit: monetag.dailyLimit,
      remaining,
      next_reset_at: dayEnd.toISOString(),
      earned_24h: watched * monetag.reward,
      popup_task_enabled: adsEnabled,
      popup_task_claimed: Boolean(popupEvent),
      popup_task_remaining: popupEvent ? 0 : 1,
      popup_task_reward: 5,
      mining_ads_enabled: adsEnabled,
      message: remaining > 0
        ? 'Rewarded ads are available.'
        : 'Daily rewarded ad limit reached.'
    });
  } catch (error) {
    console.error('Ad status error:', error);
    return res.status(500).json({
      error: 'Could not load ad status'
    });
  }
});

app.all('/api/ad-webhook', (req, res) => {
  res.status(503).json({
    error: 'Ad rewards are disabled. No provider callback is active.'
  });
});

// Authentication.
app.post('/api/auth', requireMiniApp, async (req, res) => {
  try {
    await saveUser(req.telegramUser);

    return res.json({
      ok: true,
      user: {
        id: req.telegramUser.id,
        first_name: req.telegramUser.first_name || ''
      }
    });
  } catch (error) {
    console.error('Auth error:', error);
    return res.status(500).json({
      error: 'Could not save user'
    });
  }
});

// Existing legacy USDT account.
app.get('/api/me', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('users')
      .select('telegram_id, username, first_name, balance, total_earned, created_at')
      .eq('telegram_id', req.telegramUser.id)
      .maybeSingle();

    if (error) throw error;

    if (!data) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.set('Cache-Control', 'no-store');

    return res.json({ user: data });
  } catch (error) {
    console.error('Account error:', error);
    return res.status(500).json({
      error: 'Could not load account'
    });
  }
});

// ANV account and authoritative active mining session.
app.get('/api/anv/me', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);

    await ensureAnvAccount(telegramId);

    const [
      accountResult,
      sessionResult,
      miningHours,
      dailyReward,
      referralReward
    ] = await Promise.all([
      supabase
        .from('anv_accounts')
        .select('telegram_id, balance, total_earned, mining_level, created_at')
        .eq('telegram_id', telegramId)
        .maybeSingle(),

      supabase
        .from('anv_mining_sessions')
        .select('id, reward, started_at, ends_at, status')
        .eq('telegram_id', telegramId)
        .eq('status', 'active')
        .order('started_at', { ascending: false })
        .limit(1)
        .maybeSingle(),

      getAnvSetting('mining_cycle_hours', 24),
      getAnvSetting('daily_checkin_reward', 0),
      getAnvSetting('referral_reward', 0)
    ]);

    if (accountResult.error) throw accountResult.error;
    if (sessionResult.error) throw sessionResult.error;

    res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.set('Pragma', 'no-cache');

    const currentBalance = Math.max(0, Number(accountResult.data?.balance || 0));
    // First six ranks unlock every 1,000 ANV; after Legendary, each next rank requires double the previous threshold.
    let miningLevel = Math.min(6, Math.floor(currentBalance / 1000) + 1);
    let nextRankThreshold = 10000;
    while (currentBalance >= nextRankThreshold && miningLevel < 1000) {
      miningLevel += 1;
      if (nextRankThreshold > currentBalance / 2) break;
      nextRankThreshold *= 2;
    }
    const currentRankThreshold = miningLevel <= 1 ? 0 : miningLevel <= 6 ? (miningLevel - 1) * 1000 : 10000 * Math.pow(2, miningLevel - 7);
    const followingRankThreshold = miningLevel < 6 ? miningLevel * 1000 : 10000 * Math.pow(2, miningLevel - 6);
    // Bronze through Legendary add 10 ANV per rank; Mythic onward doubles daily income each rank.
    const currentMiningReward = miningLevel <= 6
      ? miningLevel * 10
      : 60 * Math.pow(2, miningLevel - 6);
    const accountData = accountResult.data || {
      telegram_id: telegramId,
      balance: 0,
      total_earned: 0,
      mining_level: 1
    };
    accountData.mining_level = miningLevel;

    return res.json({
      ok: true,
      server_time: new Date().toISOString(),
      account: accountData,
      mining: sessionResult.data || null,
      settings: {
        mining_reward: currentMiningReward,
        mining_cycle_hours: miningHours,
        rank_current_threshold: currentRankThreshold,
        rank_next_threshold: followingRankThreshold,
        daily_checkin_reward: dailyReward,
        referral_reward: referralReward,
        withdraw_enabled: true,
        swap_enabled: cfg.anvSwapEnabled,
        swap_rate: 2000
      }
    });
  } catch (error) {
    console.error('ANV account error:', error);
    return res.status(500).json({
      error: 'Could not load ANV account'
    });
  }
});

// ANV -> USDT or ANV -> GRAM. GRAM conversion is one atomic database transaction;
// it never credits the intermediate USDT amount to the user's spendable USDT wallet.
app.post('/api/anv/swap', requireMiniApp, async (req, res) => {
  try {
    if (!cfg.anvSwapEnabled) return res.status(503).json({error:'ANV Swap is temporarily unavailable.'});
    const amount = Number(req.body.amount);
    const destinationAsset = String(req.body.destination_asset || 'USDT').toUpperCase();
    if (!Number.isSafeInteger(amount) || amount <= 0) return res.status(400).json({error:'Enter a whole-number ANV amount greater than zero.'});
    if (!['USDT','GRAM'].includes(destinationAsset)) return res.status(400).json({error:'Choose USDT or GRAM as the receive asset.'});

    if (destinationAsset === 'GRAM') {
      const gramUsdPrice = await getGramUsdPrice();
      const {data,error} = await supabase.rpc('anv_swap_to_gram', {
        p_telegram_id:Number(req.telegramUser.id),
        p_anv_amount:amount,
        p_gram_usd_price:gramUsdPrice
      });
      if (error) throw error;
      if (!data || data.ok !== true) {
        const messages = {
          invalid_amount:'Enter a valid ANV amount.',
          anv_account_missing:'ANV account not found. Refresh and try again.',
          user_missing:'User wallet not found. Refresh and try again.',
          insufficient_anv:'Your ANV balance is not enough for this swap.',
          gram_wallet_missing:'GRAM wallet could not be prepared. No balance was changed.',
          amount_overflow:'This swap amount is too large.'
        };
        return res.status(400).json({ok:false,reason:data?.reason||'swap_failed',error:messages[data?.reason]||'ANV to GRAM swap could not be completed.'});
      }
      res.set('Cache-Control','no-store');
      return res.json({ok:true,destination_asset:'GRAM',transaction_id:data.transaction_id,anv_debited:data.anv_debited,gram_credited:Number(data.gram_credited||0),gram_balance:Number(data.gram_balance||0),gram_usd_price:gramUsdPrice});
    }

    const {data,error} = await supabase.rpc('anv_swap_to_usdt', {
      p_telegram_id:Number(req.telegramUser.id),
      p_anv_amount:amount
    });
    if (error) throw error;
    if (!data || data.ok !== true) {
      const messages = {
        invalid_amount:'Enter a valid ANV amount.',
        anv_account_missing:'ANV account not found. Refresh and try again.',
        usdt_account_missing:'USDT wallet not found. Refresh and try again.',
        insufficient_anv:'Your ANV balance is not enough for this swap.',
        amount_overflow:'This swap amount is too large.'
      };
      return res.status(400).json({ok:false,reason:data?.reason||'swap_failed',error:messages[data?.reason]||'Swap could not be completed.'});
    }
    res.set('Cache-Control','no-store');
    return res.json({ok:true,destination_asset:'USDT',transaction_id:data.transaction_id,anv_debited:data.anv_debited,usdt_credited:data.usdt_credited,usdt_balance:data.usdt_balance,usdt_amount:(Number(data.usdt_credited)/1000000).toFixed(6),rate_anv_per_usdt:2000});
  } catch (error) {
    console.error('ANV Swap error:',error);
    return res.status(500).json({error:'Could not complete ANV Swap. Your balances are changed only when the database transaction succeeds.'});
  }
});

// Mining start: use the database RPC; never create a client-only session.
app.post('/api/anv/mining/start', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);

    const { data: verifiedAd, error: verifiedAdError } = await supabase
      .from('monetag_mining_start_events')
      .select('ymid')
      .eq('telegram_id', telegramId)
      .is('consumed_at', null)
      .order('verified_at', { ascending: true })
      .limit(1)
      .maybeSingle();

    if (verifiedAdError) throw verifiedAdError;
    if (!verifiedAd) {
      return res.status(409).json({
        ok: false,
        reason: 'verified_ad_required',
        error: 'Watch and complete the Monetag ad before starting mining.'
      });
    }

    const { data: consumedAd, error: consumeAdError } = await supabase
      .from('monetag_mining_start_events')
      .update({ consumed_at: new Date().toISOString() })
      .eq('ymid', verifiedAd.ymid)
      .eq('telegram_id', telegramId)
      .is('consumed_at', null)
      .select('ymid')
      .maybeSingle();

    if (consumeAdError) throw consumeAdError;
    if (!consumedAd) {
      return res.status(409).json({
        ok: false,
        reason: 'verified_ad_required',
        error: 'The verified ad was already used. Please watch the ad again.'
      });
    }

    await ensureAnvAccount(telegramId);

    const { data, error } = await supabase.rpc('anv_start_mining', {
      p_telegram_id: telegramId
    });

    if (error) throw error;

    const {
      data: activeSession,
      error: sessionError
    } = await supabase
      .from('anv_mining_sessions')
      .select('id, reward, started_at, ends_at, status')
      .eq('telegram_id', telegramId)
      .eq('status', 'active')
      .order('started_at', { ascending: false })
      .limit(1)
      .maybeSingle();

    if (sessionError) throw sessionError;

    if (activeSession) {
      res.set('Cache-Control', 'no-store');

      return res.json({
        ok: true,
        existing: data?.reason === 'already_active',
        mining: activeSession
      });
    }

    const reason = data?.reason || 'could_not_start';

    const messages = {
      reward_not_configured: 'Mining reward has not been configured yet.',
      already_active: 'Your active mining session could not be loaded.'
    };

    return res.status(409).json({
      ok: false,
      reason,
      error: messages[reason] || 'Could not start mining.',
      ends_at: data?.ends_at || null
    });
  } catch (error) {
    console.error('ANV mining start error:', error);
    return res.status(500).json({
      ok: false,
      error: 'Could not start mining'
    });
  }
});

// Mining collect.
app.post('/api/anv/mining/collect', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase.rpc(
      'anv_collect_mining_with_ad',
      { p_telegram_id: Number(req.telegramUser.id) }
    );

    if (error) throw error;

    if (!data || data.ok !== true) {
      const reason = data?.reason || 'not_ready';

      const messages = {
        no_active_mining: 'There is no active mining session.',
        no_active_session: 'There is no active mining session.',
        not_finished: 'Mining is not finished yet.',
        not_ready: 'Mining is not finished yet.',
        mining_ad_required: 'Watch the Monetag mining ad before collecting.',
        ad_required: 'Watch the Monetag mining ad before collecting.',
        mining_ad_not_verified: 'The mining ad is not verified yet. Please watch it again.'
      };

      res.set('Cache-Control', 'no-store');

      return res.status(409).json({
        ok: false,
        reason,
        error: messages[reason] || 'Could not collect mining reward.',
        ends_at: data?.ends_at || null
      });
    }

    res.set('Cache-Control', 'no-store');

    return res.json({
      ok: true,
      reward: data.reward,
      account: data.account || null
    });
  } catch (error) {
    console.error('ANV mining collect error:', error);
    return res.status(500).json({
      ok: false,
      error: 'Could not collect mining reward'
    });
  }
});

// Daily check-in status and claim.
app.get('/api/anv/daily/status', requireMiniApp, async (req, res) => {
  try {
    const today = new Date().toISOString().slice(0, 10);
    const telegramId = Number(req.telegramUser.id);
    const [{ data, error }, { data: streak, error: streakError }] = await Promise.all([
      supabase.from('anv_task_claims').select('id, task_id, claim_date, reward')
        .eq('telegram_id', telegramId).eq('task_id', 'daily_checkin').eq('claim_date', today).maybeSingle(),
      supabase.from('anv_daily_checkin_streaks').select('streak_day,last_claim_date')
        .eq('telegram_id', telegramId).maybeSingle()
    ]);
    if (error) throw error;
    if (streakError) throw streakError;
    const lastDate = streak?.last_claim_date ? new Date(streak.last_claim_date + 'T00:00:00Z') : null;
    const todayDate = new Date(today + 'T00:00:00Z');
    const daysSince = lastDate ? Math.round((todayDate - lastDate) / 86400000) : 99;
    const currentStreak = daysSince === 1 ? Number(streak?.streak_day || 0) : 0;
    const nextDay = currentStreak >= 7 ? 1 : currentStreak + 1;
    const rewards = [2, 5, 6, 8, 10, 12, 15];
    res.set('Cache-Control', 'no-store');
    return res.json({ claimed: Boolean(data), task_id: 'daily_checkin', claim_date: today,
      reward: data?.reward || 0, streak_day: Number(streak?.streak_day || 0),
      next_day: nextDay, next_reward: rewards[nextDay - 1] });
  } catch (error) {
    console.error('ANV daily status error:', error);
    return res.status(500).json({
      error: 'Could not load daily check-in status'
    });
  }
});

app.post('/api/anv/daily/claim', requireMiniApp, async (req, res) => {
  try {
    await ensureAnvAccount(req.telegramUser.id);

    const { data, error } = await supabase.rpc('anv_claim_daily_streak', {
      p_telegram_id: Number(req.telegramUser.id)
    });

    if (error) throw error;

    if (!data || data.ok !== true) {
      const reason = data?.reason || 'could_not_claim';

      const messages = {
        reward_not_configured: 'Daily check-in reward is not configured yet.',
        already_claimed: 'You have already claimed today’s check-in reward.'
      };

      return res.status(409).json({
        ok: false,
        reason,
        error: messages[reason] || 'Could not claim daily reward.'
      });
    }

    return res.json({
      ok: true,
      reward: data.reward
    });
  } catch (error) {
    console.error('ANV daily claim error:', error);
    return res.status(500).json({
      error: 'Could not claim daily reward'
    });
  }
});

// ---------------- AUTOMATIC ANV DEPOSITS + REVERSE SWAP ----------------
const depositCfg = {
  tonApiKey: process.env.TONCENTER_API_KEY || '',
  bscRpc: process.env.BSC_RPC_URL || '',
  bep20Address: process.env.USDT_BEP20_ADDRESS || '0xB003cEE60dfc08920Ab08C0E4A06F690b57391c4',
  tonAddress: process.env.USDT_TON_ADDRESS || 'UQBNq9_4nT3vj1lKz6q8RWTBf7ylPw_WksQT26rHCGj8pwCG',
  gramAddress: process.env.GRAM_TON_ADDRESS || 'UQBNq9_4nT3vj1lKz6q8RWTBf7ylPw_WksQT26rHCGj8pwCG',
  usdtBep20Contract: (process.env.USDT_BEP20_CONTRACT || '0x55d398326f99059fF775485246999027B3197955').toLowerCase(),
  usdtTonMaster: process.env.USDT_TON_MASTER || 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs'
};
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
let depositScanBusy = false;
let bscScanCursor = null;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function tonGet(path, params = {}) {
  const url = new URL('https://toncenter.com/api/v3/' + path);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
  const headers = depositCfg.tonApiKey ? { 'X-API-Key': depositCfg.tonApiKey } : {};
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(`TON API ${response.status}`);
  return response.json();
}
async function bscRpc(method, params = []) {
  if (!depositCfg.bscRpc) throw new Error('BSC_RPC_URL is not configured');
  const response = await fetch(depositCfg.bscRpc, { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({jsonrpc:'2.0',id:1,method,params}), signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(`BSC RPC ${response.status}`);
  const json = await response.json();
  if (json.error) throw new Error(json.error.message || 'BSC RPC error');
  return json.result;
}
function rawToBigInt(v) { try { return BigInt(String(v || '0')); } catch { return 0n; } }

function normalizeTonAddress(value) {
  const input = String(value || '').trim();
  const raw = input.match(/^(-?\\d+):([0-9a-fA-F]{64})$/);
  if (raw) return `${Number(raw[1])}:${raw[2].toLowerCase()}`;
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    const bytes = Buffer.from(padded, 'base64');
    if (bytes.length !== 36) return '';
    const tag = bytes[0] & 0x7f;
    if (tag !== 0x11 && tag !== 0x51) return '';
    const workchain = bytes.readInt8(1);
    return `${workchain}:${bytes.subarray(2, 34).toString('hex')}`;
  } catch {
    return '';
  }
}
function usdToAnv(usd) { return Math.floor(Number(usd) * 2000); }
// Shared live TON/USD quote cache. This prevents swap bursts from exhausting
// public price APIs while keeping quotes fresh for balance-changing operations.
let gramUsdPriceCache = { price: 0, fetchedAt: 0 };
let gramUsdPriceInFlight = null;
const gramUsdProviderCooldowns = new Map();
const GRAM_PRICE_CACHE_TTL_MS = 30000;
// A verified quote may be reused for at most five minutes during provider outages.
// The durable copy lives in the existing anv_settings table, so Render restarts
// do not immediately erase the last known verified quote.
const GRAM_PRICE_STALE_LIMIT_MS = 5 * 60 * 1000;
const GRAM_PRICE_SETTING_KEY = 'gram_usd_price_cache';

async function getGramUsdPrice() {
  const now = Date.now();
  if (gramUsdPriceCache.price > 0 && now - gramUsdPriceCache.fetchedAt <= GRAM_PRICE_CACHE_TTL_MS) {
    return gramUsdPriceCache.price;
  }
  if (gramUsdPriceInFlight) return gramUsdPriceInFlight;

  gramUsdPriceInFlight = (async () => {
    const providers = [
      {
        name: 'CoinGecko',
        url: 'https://api.coingecko.com/api/v3/simple/price?ids=the-open-network&vs_currencies=usd',
        readPrice: data => Number(data?.['the-open-network']?.usd)
      },
      {
        name: 'Binance',
        url: 'https://api.binance.com/api/v3/ticker/price?symbol=TONUSDT',
        readPrice: data => Number(data?.price)
      },
      {
        name: 'OKX',
        url: 'https://www.okx.com/api/v5/market/ticker?instId=TON-USDT',
        readPrice: data => data?.code === '0' ? Number(data?.data?.[0]?.last) : 0
      },
      {
        name: 'Bybit',
        url: 'https://api.bybit.com/v5/market/tickers?category=spot&symbol=TONUSDT',
        readPrice: data => data?.retCode === 0 ? Number(data?.result?.list?.[0]?.lastPrice) : 0
      },
      {
        name: 'Gate.io',
        url: 'https://api.gateio.ws/api/v4/spot/tickers?currency_pair=TON_USDT',
        readPrice: data => Number(Array.isArray(data) ? data?.[0]?.last : 0)
      },
      {
        name: 'KuCoin',
        url: 'https://api.kucoin.com/api/v1/market/orderbook/level1?symbol=TON-USDT',
        readPrice: data => data?.code === '200000' ? Number(data?.data?.price) : 0
      },
      {
        name: 'HTX',
        url: 'https://api.huobi.pro/market/detail/merged?symbol=tonusdt',
        readPrice: data => data?.status === 'ok' ? Number(data?.tick?.close) : 0
      },
      {
        name: 'CoinPaprika',
        url: 'https://api.coinpaprika.com/v1/tickers/toncoin-the-open-network?quotes=USD',
        readPrice: data => Number(data?.quotes?.USD?.price)
      }
    ];

    const failures = [];
    const checks = providers
      .filter(provider => (gramUsdProviderCooldowns.get(provider.name) || 0) <= Date.now())
      .map(async provider => {
        try {
          const response = await fetch(provider.url, {
            headers: { accept: 'application/json', 'user-agent': 'ANV-Verse/1.0' },
            signal: AbortSignal.timeout(6500)
          });
          if (!response.ok) {
            const status = response.status;
            const cooldown = status === 429 ? 60000
              : (status === 402 || status === 451 || status === 403) ? 1800000
              : status >= 500 ? 20000 : 120000;
            gramUsdProviderCooldowns.set(provider.name, Date.now() + cooldown);
            failures.push(`${provider.name}: HTTP ${status}`);
            console.warn(`[GRAM PRICE] ${provider.name} returned HTTP ${status}; cooldown ${Math.round(cooldown / 1000)}s`);
            return null;
          }

          const data = await response.json();
          const price = provider.readPrice(data);
          if (!Number.isFinite(price) || price <= 0) {
            gramUsdProviderCooldowns.set(provider.name, Date.now() + 30000);
            failures.push(`${provider.name}: invalid price`);
            console.warn(`[GRAM PRICE] ${provider.name} returned an invalid price`);
            return null;
          }

          gramUsdProviderCooldowns.delete(provider.name);
          console.info(`[GRAM PRICE] ${provider.name} quote: ${price}`);
          return { name: provider.name, price };
        } catch (error) {
          const detail = error?.name === 'TimeoutError'
            ? 'timeout after 6.5 seconds'
            : (error?.message || 'request failed');
          gramUsdProviderCooldowns.set(provider.name, Date.now() + 15000);
          failures.push(`${provider.name}: ${detail}`);
          console.warn(`[GRAM PRICE] ${provider.name} request failed: ${detail}`);
          return null;
        }
      });

    const quotes = (await Promise.all(checks)).filter(Boolean);
    if (quotes.length) {
      const sorted = quotes.map(item => item.price).sort((a, b) => a - b);
      const middle = Math.floor(sorted.length / 2);
      const median = sorted.length % 2
        ? sorted[middle]
        : (sorted[middle - 1] + sorted[middle]) / 2;
      // Ignore a clearly divergent exchange quote when multiple sources agree.
      const agreeing = quotes.filter(item => Math.abs(item.price - median) / median <= 0.05);
      const selected = agreeing.length
        ? agreeing.map(item => item.price).sort((a, b) => a - b)
        : sorted;
      const index = Math.floor(selected.length / 2);
      const price = selected.length % 2
        ? selected[index]
        : (selected[index - 1] + selected[index]) / 2;

      const fetchedAt = Date.now();
      gramUsdPriceCache = { price, fetchedAt };
      // Persist the verified quote in the existing settings table. A persistence
      // failure must not discard a valid live quote or block a completed swap.
      try {
        const { error: cacheWriteError } = await supabase
          .from('anv_settings')
          .upsert(
            { setting_key: GRAM_PRICE_SETTING_KEY, setting_value: JSON.stringify({ price, fetchedAt }) },
            { onConflict: 'setting_key' }
          );
        if (cacheWriteError) throw cacheWriteError;
      } catch (cacheError) {
        console.warn('[GRAM PRICE] Could not persist verified quote:', cacheError?.message || cacheError);
      }
      console.info(`[GRAM PRICE] Live TON/USD quote accepted: ${price} from ${agreeing.length || quotes.length}/${quotes.length} agreeing provider(s)`);
      return price;
    }

    // First use this process's cache, then recover the same verified quote from
    // Supabase so a Render restart or another instance does not lose it.
    let cachedQuote = gramUsdPriceCache;
    let cacheAge = Date.now() - cachedQuote.fetchedAt;
    if (!(cachedQuote.price > 0 && cacheAge <= GRAM_PRICE_STALE_LIMIT_MS)) {
      try {
        const { data: savedQuote, error: cacheReadError } = await supabase
          .from('anv_settings')
          .select('setting_value')
          .eq('setting_key', GRAM_PRICE_SETTING_KEY)
          .maybeSingle();
        if (cacheReadError) throw cacheReadError;
        const rawSavedQuote = savedQuote?.setting_value;
        const parsed = typeof rawSavedQuote === 'string' ? JSON.parse(rawSavedQuote || '{}') : (rawSavedQuote || {});
        const savedPrice = Number(parsed?.price);
        const savedFetchedAt = Number(parsed?.fetchedAt);
        const savedAge = Date.now() - savedFetchedAt;
        if (Number.isFinite(savedPrice) && savedPrice > 0 && Number.isFinite(savedFetchedAt) && savedAge >= 0 && savedAge <= GRAM_PRICE_STALE_LIMIT_MS) {
          cachedQuote = { price: savedPrice, fetchedAt: savedFetchedAt };
          gramUsdPriceCache = cachedQuote;
          cacheAge = savedAge;
        }
      } catch (cacheError) {
        console.warn('[GRAM PRICE] Could not read persisted verified quote:', cacheError?.message || cacheError);
      }
    }
    if (cachedQuote.price > 0 && cacheAge >= 0 && cacheAge <= GRAM_PRICE_STALE_LIMIT_MS) {
      console.warn(`[GRAM PRICE] Providers unavailable; using last verified quote (${Math.ceil(cacheAge / 1000)}s old). ${failures.join(' | ')}`);
      return cachedQuote.price;
    }

    console.error('[GRAM PRICE] No live provider available and no sufficiently fresh verified quote:', failures.join(' | ') || 'all providers cooling down');
    throw new Error('Live GRAM price is temporarily unavailable. Please try again shortly.');
  })();

  try {
    return await gramUsdPriceInFlight;
  } finally {
    gramUsdPriceInFlight = null;
  }
}
app.get('/api/anv/deposit/rate', requireMiniApp, async (req,res)=>{
  try { const network=String(req.query.network||'').toUpperCase(); if(network!=='GRAM_TON')return res.status(400).json({error:'Unsupported rate request.'}); const gram_usd_price=await getGramUsdPrice(); res.set('Cache-Control','no-store'); return res.json({gram_usd_price,gram_per_anv:0.0005/gram_usd_price}); }
  catch(e){return res.status(503).json({error:e.message||'Live GRAM price is temporarily unavailable.'});}
});

// Separate GRAM wallet: USDT is converted at the live GRAM/USD market price.
app.get('/api/gram-wallet', requireMiniApp, async (req,res) => {
  try {
    const [wallet, price] = await Promise.all([
      supabase.from('gram_wallets').select('balance').eq('telegram_id',req.telegramUser.id).maybeSingle(),
      getGramUsdPrice()
    ]);
    if(wallet.error) throw wallet.error;
    const {data:user,error:userError}=await supabase.from('users').select('balance').eq('telegram_id',req.telegramUser.id).maybeSingle();
    if(userError) throw userError;
    res.set('Cache-Control','no-store');
    return res.json({gram_balance:Number(wallet.data?.balance||0),usdt_balance:Number(user?.balance||0)/1000000,gram_usd_price:price,minimum_gram_withdrawal:0.5});
  } catch(e) { console.error('GRAM wallet read error:',e); return res.status(503).json({error:e.message||'Could not load GRAM wallet.'}); }
});

app.post('/api/gram-wallet/convert', requireMiniApp, async (req,res) => {
  try {
    const usdt=Number(req.body.usdt_amount);
    if(!Number.isFinite(usdt)||usdt<=0||usdt>1000000) return res.status(400).json({error:'Enter a valid USDT amount.'});
    const micro=Math.round(usdt*1000000);
    if(!Number.isSafeInteger(micro)||micro<=0) return res.status(400).json({error:'USDT amount is too small.'});
    // Always fetch a fresh market quote at conversion time. No stale fallback.
    const price=await getGramUsdPrice();
    const gram=Number(((micro/1000000)/price).toFixed(9));
    if(!Number.isFinite(gram)||gram<=0) return res.status(503).json({error:'Live GRAM conversion is unavailable.'});
    const {data,error}=await supabase.rpc('convert_usdt_to_gram_wallet',{p_telegram_id:req.telegramUser.id,p_usdt_micro:micro,p_gram_amount:gram,p_gram_usd_price:price});
    if(error) throw error;
    if(!data?.ok) return res.status(data?.reason==='insufficient_usdt'?400:409).json({error:data?.reason==='insufficient_usdt'?'Insufficient USDT balance.':'Conversion could not be completed. Please try again.'});
    return res.json({ok:true,usdt_debited:micro/1000000,gram_credited:gram,gram_usd_price:price,gram_balance:Number(data.gram_balance||0)});
  } catch(e) { console.error('USDT to GRAM conversion error:',e); return res.status(503).json({error:e.message||'Conversion failed. Your balance was not changed.'}); }
});

app.post('/api/gram-wallet/reverse-convert', requireMiniApp, async (req,res) => {
  try {
    const gram=Number(req.body.gram_amount);
    if(!Number.isFinite(gram)||gram<=0||gram>1e12) return res.status(400).json({error:'Enter a valid GRAM amount.'});
    const price=await getGramUsdPrice();
    const micro=Math.round(gram*price*1000000);
    if(!Number.isSafeInteger(micro)||micro<=0) return res.status(400).json({error:'GRAM amount is too small to convert.'});
    const {data,error}=await supabase.rpc('convert_gram_to_usdt_wallet',{p_telegram_id:req.telegramUser.id,p_gram_amount:Number(gram.toFixed(9)),p_usdt_micro:micro,p_gram_usd_price:price});
    if(error) throw error;
    if(!data?.ok) return res.status(data?.reason==='insufficient_gram'?400:409).json({error:data?.reason==='insufficient_gram'?'Insufficient GRAM balance.':'Conversion could not be completed. Please try again.'});
    return res.json({ok:true,gram_debited:Number(gram.toFixed(9)),usdt_credited:micro/1000000,gram_usd_price:price,usdt_balance:Number(data.usdt_balance||0)/1000000});
  } catch(e) { console.error('GRAM to USDT conversion error:',e); return res.status(503).json({error:e.message||'Conversion failed. Your balance was not changed.'}); }
});

app.post('/api/gram-wallet/withdraw', requireMiniApp, async (req,res) => {
  try {
    const amount=Number(req.body.amount), address=String(req.body.address||'').trim();
    if(!Number.isFinite(amount)||amount<=0||amount>1e12) return res.status(400).json({error:'Enter a valid GRAM amount.'});
    const state=await getWithdrawalHistoryState(req.telegramUser.id);
    if(state.pending) return res.status(409).json({error:'Your previous withdrawal is still awaiting review.'});
    if(state.today) return res.status(429).json({error:'You have already submitted a withdrawal today. Please try again tomorrow.'});
    const price=await getGramUsdPrice();
    if(!state.hasApproved){
      // The first trial withdrawal is exactly 0.01 GRAM.
      const trial=0.01;
      if(Math.abs(amount-trial)>0.0000000005)return res.status(400).json({error:'Your first test withdrawal must be exactly 0.010000000 GRAM.'});
    } else {
      if(Math.abs(amount-Number(amount.toFixed(4)))>1e-9) return res.status(400).json({error:'GRAM withdrawal amount can have up to 4 decimal places.'});
      if(amount<0.5) return res.status(400).json({error:'Minimum GRAM withdrawal is 0.5 GRAM.'});
    }
    if(!validTonAddress(address)) return res.status(400).json({error:'Enter a valid TON wallet address.'});
    const slotReserved=await reserveDailyWithdrawalSlot(req.telegramUser.id);
    if(!slotReserved) return res.status(429).json({error:'You have already submitted a withdrawal today. Please try again tomorrow.'});
    const {data,error}=await supabase.rpc('create_gram_wallet_withdrawal',{p_telegram_id:req.telegramUser.id,p_amount:Number(amount.toFixed(9)),p_address:address,p_gram_usd_price:price});
    if(error){await releaseDailyWithdrawalSlot(req.telegramUser.id);throw error;}
    if(!data?.ok){await releaseDailyWithdrawalSlot(req.telegramUser.id);return res.status(400).json({error:data?.reason==='insufficient_gram'?'Insufficient GRAM balance.':data?.reason==='pending_request'?'You already have a pending GRAM withdrawal.':'Could not create GRAM withdrawal.'});}
    const user=req.telegramUser;
    const displayName=[user.first_name,user.last_name].filter(Boolean).join(' ')||'User';
    const username=user.username?`@${user.username}`:'';
    const adminMessage=`🔔 NEW WITHDRAWAL REQUEST\n━━━━━━━━━━━━━━━━━━\n👤 User: ${escapeTelegramText(displayName)}${username?' ('+escapeTelegramText(username)+')':''}\n🆔 Telegram ID: ${user.id}\n💵 Amount: ${amount.toFixed(9)} GRAM\n🪙 Asset: GRAM (TON)\n💲 Indicative value: $${(amount*price).toFixed(4)}\n📬 Wallet: ${address}\n━━━━━━━━━━━━━━━━━━\n📌 Status: PENDING\n🧾 Request ID: ${data.id}`;
    let notified=false;
    try { await bot.telegram.sendMessage(cfg.adminId,adminMessage,Markup.inlineKeyboard([[Markup.button.callback('✅ Approve',`gramwd_approve_${data.id}`),Markup.button.callback('❌ Reject + Refund',`gramwd_reject_${data.id}`)]])); notified=true; }
    catch(e){console.error('GRAM withdrawal admin notification failed:',e)}
    return res.json({ok:true,withdrawal_id:data.id,admin_notified:notified});
  } catch(e) {
    console.error('GRAM wallet withdrawal error:', {
      message:e?.message || String(e), code:e?.code || null,
      details:e?.details || null, hint:e?.hint || null, stack:e?.stack || null
    });
    return res.status(500).json({error:'Could not create GRAM withdrawal request. Please try again; if it repeats, contact support.'});
  }
});

app.get('/api/gram-wallet/withdrawals', requireMiniApp, async (req,res) => {
  try { const {data,error}=await supabase.from('gram_wallet_withdrawals').select('id,amount,indicative_usd,status,created_at,processed_at').eq('telegram_id',req.telegramUser.id).order('created_at',{ascending:false}).limit(30); if(error)throw error; return res.json({withdrawals:data||[]}); }
  catch(e){console.error('GRAM wallet history error:',e);return res.status(500).json({error:'Could not load GRAM withdrawal history.'})}
});
function toHexAddress(address) { return '0x' + String(address).toLowerCase().replace(/^0x/, '').padStart(64, '0'); }

app.post('/api/anv/swap/reverse', requireMiniApp, async (req, res) => {
  try {
    if (!cfg.anvSwapEnabled) return res.status(503).json({error:'ANV Swap is temporarily unavailable.'});
    const usdt = Number(req.body.usdt_amount);
    if (!Number.isFinite(usdt) || usdt <= 0 || !Number.isSafeInteger(Math.round(usdt * 1000000))) return res.status(400).json({error:'Enter a valid USDT amount.'});
    const micro = Math.round(usdt * 1000000);
    if (micro % 500 !== 0) return res.status(400).json({error:'Amount must convert to a whole ANV amount.'});
    const {data,error} = await supabase.rpc('anv_swap_from_usdt',{p_telegram_id:Number(req.telegramUser.id),p_usdt_micro_amount:micro});
    if (error) throw error;
    if (!data?.ok) {
      const messages={invalid_amount:'Enter a valid USDT amount.',anv_account_missing:'ANV wallet not found.',usdt_account_missing:'USDT wallet not found.',insufficient_usdt:'Your USDT balance is not enough.',amount_overflow:'Amount is too large.'};
      return res.status(400).json({error:messages[data?.reason]||'Swap could not be completed.',reason:data?.reason});
    }
    res.set('Cache-Control','no-store');
    return res.json({ok:true,usdt_debited:micro,anv_credited:data.anv_credited,anv_balance:data.anv_balance,usdt_balance:data.usdt_balance});
  } catch(error) { console.error('USDT to ANV swap error:',error); return res.status(500).json({error:'USDT to ANV swap failed.'}); }
});

app.post('/api/anv/deposit/invoice', requireMiniApp, async (req,res) => {
  let exactText='';
  try {
    const network=String(req.body.network||'').toUpperCase();
    if (!['GRAM_TON','USDT_TON','USDT_BEP20'].includes(network)) return res.status(400).json({error:'Choose a supported deposit network.'});
    // If this user already has an unexpired pending order on the selected
    // network, always reopen that exact order before considering the newly
    // entered amount. The existing order screen already provides payment
    // details, live scanner status and the explicit CANCEL ORDER action.
    const requestedAmount=req.body.amount ?? req.body.usd_amount;
    const nowIso=new Date().toISOString();
    const {data:ownOrders,error:ownLookupError}=await supabase.from('anv_deposit_invoices')
      .select('id,network,asset,deposit_address,expected_amount_raw,expected_amount_display,credit_anv,status,expires_at')
      .eq('telegram_id',Number(req.telegramUser.id)).eq('network',network).eq('status','pending')
      .gt('expires_at',nowIso).order('created_at',{ascending:false}).limit(100);
    if(ownLookupError) throw ownLookupError;
    // Do not reopen an unrelated pending order. Different exact amounts on
    // the same network may each have their own pending invoice.
    const entered=Number(requestedAmount);
    if(!Number.isFinite(entered)||entered<=0) return res.status(400).json({error:'Enter the amount you want to pay.'});
    let usd=entered,gramPrice=0;
    if(network==='GRAM_TON') {
      gramPrice=await getGramUsdPrice();
      // New frontend sends GRAM units. Legacy callers may still send usd_amount.
      usd=req.body.amount!=null?entered*gramPrice:entered;
    }
    // Enforce the minimum in the currency the user actually enters:
    // 0.1 GRAM for GRAM TON, and 0.1 USDT for either USDT network.
    const minimumPaymentAmount = 0.1;
    if(!Number.isFinite(entered)||entered<minimumPaymentAmount||!Number.isFinite(usd)||usd<=0||usd>10000) {
      return res.status(400).json({error:network==='GRAM_TON'?'Minimum deposit is 0.1 GRAM.':'Minimum deposit is 0.1 USDT.'});
    }
    if (network==='USDT_BEP20'&&!depositCfg.bscRpc) return res.status(503).json({error:'BEP20 automatic verification is not configured on the server.'});
    if (network!=='USDT_BEP20'&&!depositCfg.tonApiKey) return res.status(503).json({error:'TON automatic verification is not configured on the server.'});
    let asset, address, decimals, display, raw, usdValue=usd;
    if(network!=='GRAM_TON'&&Math.abs(usd*100-Math.round(usd*100))>0.000001) return res.status(400).json({error:'Enter the USDT amount using up to 2 decimal places.'});
    if(network==='USDT_BEP20') { asset='USDT';address=depositCfg.bep20Address;decimals=18;display=usd; }
    else if(network==='USDT_TON') { asset='USDT';address=depositCfg.tonAddress;decimals=6;display=usd; }
    else {
      asset='GRAM';address=depositCfg.gramAddress;decimals=9;
      display=usd/gramPrice;
    }
    // The invoice amount must always remain exactly what the user selected.
    // Never append a hidden suffix. Active/cancelled invoices reserve that exact
    // network + raw amount until expiry so a payment cannot be credited twice
    // or attributed to another user's order. A database unique index (migration
    // supplied with this update) closes the race between simultaneous requests.
    if(network==='GRAM_TON' && Math.abs(entered*1e9-Math.round(entered*1e9))>0.0001) {
      return res.status(400).json({error:'Enter the GRAM amount using up to 9 decimal places.'});
    }
    const cents=BigInt(Math.round(usd*100));
    const exactRaw=network==='USDT_BEP20'?cents*10000000000000000n:network==='USDT_TON'?cents*10000n:BigInt(Math.round(entered*1000000000));
    exactText=exactRaw.toString();
    // A user may keep multiple pending orders on the same network as long as
    // each order has a different exact payment amount. Reuse only the matching
    // amount; do not block a new amount merely because another order is pending.
    const sameAmountOwnOrder=(ownOrders||[]).find(order=>String(order.expected_amount_raw)===exactText);
    if(sameAmountOwnOrder) {
      return res.json({ok:true,reused:true,invoice:{...sameAmountOwnOrder,display_amount:Number(sameAmountOwnOrder.expected_amount_display),usd_value:usdValue,credit_anv:sameAmountOwnOrder.credit_anv,decimals}});
    }
    const nowCheck=new Date().toISOString();
    const {data:matches,error:matchError}=await supabase.from('anv_deposit_invoices')
      .select('id,telegram_id,network,asset,deposit_address,expected_amount_raw,expected_amount_display,credit_anv,status,expires_at')
      .eq('network',network).eq('expected_amount_raw',exactText)
      // Cancelled orders release their amount immediately. Only pending
      // invoices reserve an exact network + amount combination.
      .eq('status','pending').gt('expires_at',nowCheck).limit(5);
    if(matchError) throw matchError;
    // If the exact amount is already reserved by THIS user's pending invoice,
    // reopen that invoice instead of returning the duplicate-amount error.
    // Never expose or reopen another user's invoice.
    const ownExactPending=(matches||[]).find(order =>
      Number(order.telegram_id)===Number(req.telegramUser.id) &&
      order.status==='pending'
    );
    if(ownExactPending) {
      return res.json({ok:true,reused:true,invoice:{
        ...ownExactPending,
        display_amount:Number(ownExactPending.expected_amount_display),
        usd_value:Number(ownExactPending.credit_anv)/2000,
        credit_anv:ownExactPending.credit_anv,
        decimals
      }});
    }
    if(matches?.length) return res.status(409).json({error:'This exact amount is already reserved by another active order on this network. Please open your existing Pending Order or choose a different amount.'});
    raw=exactText;
    display=Number(exactRaw)/10**decimals;
    const credit=usdToAnv(usdValue);
    const {data:invoice,error}=await supabase.from('anv_deposit_invoices').insert({telegram_id:Number(req.telegramUser.id),network,asset,deposit_address:address,expected_amount_raw:raw,expected_amount_display:display,credit_anv:credit,status:'pending',expires_at:new Date(Date.now()+10*60*1000).toISOString()}).select('id,network,asset,deposit_address,expected_amount_raw,expected_amount_display,credit_anv,expires_at').single();
    if(error) throw error;
    return res.json({ok:true,invoice:{...invoice,display_amount:display,usd_value:usdValue,credit_anv:credit,decimals}});
  } catch(error) {
    if(error?.code==='23505') {
      // A concurrent request may have created this same exact pending order.
      // Re-fetch only this user's matching pending invoice and reopen it.
      try {
        const {data:raceOrders}=await supabase.from('anv_deposit_invoices')
          .select('id,network,asset,deposit_address,expected_amount_raw,expected_amount_display,credit_anv,status,expires_at')
          .eq('telegram_id',Number(req.telegramUser.id)).eq('network',network)
          .eq('expected_amount_raw',typeof exactText==='string'?exactText:'')
          .eq('status','pending').gt('expires_at',new Date().toISOString()).order('created_at',{ascending:false}).limit(1);
        if(raceOrders?.length) {
          const reused= raceOrders[0];
          const raceDecimals=network==='USDT_BEP20'?18:network==='USDT_TON'?6:9;
          return res.json({ok:true,reused:true,invoice:{...reused,display_amount:Number(reused.expected_amount_display),usd_value:Number(reused.credit_anv)/2000,credit_anv:reused.credit_anv,decimals:raceDecimals}});
        }
      } catch(reopenError) { console.error('Deposit duplicate race lookup failed:',reopenError); }
      return res.status(409).json({error:'This exact amount is already being used by another pending order on this network. Choose a different amount.'});
    }
    console.error('Deposit invoice create error:',error);
    const message=String(error?.message||'');
    const status=message.includes('Live GRAM price')?503:500;
    return res.status(status).json({error:message||'Could not create deposit invoice. Please try again.'});
  }
});

app.post('/api/anv/deposit/cancel', requireMiniApp, async (req,res)=>{
  try { const id=String(req.body.invoice_id||''); if(!/^[0-9a-f-]{36}$/i.test(id)) return res.status(400).json({error:'Invalid deposit order.'}); const nextStatus=String(req.body.reason||'')==='expired'?'expired':'cancelled'; const {data,error}=await supabase.from('anv_deposit_invoices').update({status:nextStatus}).eq('id',id).eq('telegram_id',Number(req.telegramUser.id)).eq('status','pending').select('id,status').maybeSingle(); if(error)throw error; return res.json({ok:true,cancelled:!!data,status:data?.status||null}); }
  catch(error){console.error('Deposit cancel error:',error);return res.status(500).json({error:'Could not cancel deposit order.'});}
});

app.get('/api/anv/deposits', requireMiniApp, async (req,res)=>{
  try { const {data,error}=await supabase.from('anv_deposit_invoices').select('id,network,asset,expected_amount_display,credit_anv,status,transaction_hash,created_at,paid_at,expires_at').eq('telegram_id',Number(req.telegramUser.id)).order('created_at',{ascending:false}).limit(30);if(error)throw error;return res.json({deposits:data||[]}); }
  catch(error){console.error('Deposit history error:',error);return res.status(500).json({error:'Could not load deposit history.'});}
});

async function creditMatchedInvoice(invoice,event) {
  // Fail closed: a blockchain payment must have a verifiable timestamp at or
  // after this invoice was created. Never match an older wallet transaction.
  const invoiceCreatedAt=Date.parse(invoice?.created_at||'');
  const paymentTime=Number(event?.timestamp);
  if(!Number.isFinite(invoiceCreatedAt)||invoiceCreatedAt<=0||!Number.isFinite(paymentTime)||paymentTime<=0) {
    console.warn('Deposit ignored: missing/invalid invoice or blockchain timestamp',invoice?.id,event?.eventId);
    return;
  }
  if(paymentTime*1000 < invoiceCreatedAt) {
    console.warn('Deposit ignored: transaction predates invoice',invoice?.id,event?.eventId);
    return;
  }
  if(!event.hash||!event.eventId||rawToBigInt(event.amount)<=0n||rawToBigInt(event.amount)!==rawToBigInt(invoice.expected_amount_raw)) {
    console.warn('Deposit ignored: transaction identity or exact amount mismatch',invoice?.id,event?.eventId);
    return;
  }
  const {data,error}=await supabase.rpc('anv_credit_deposit_invoice',{p_invoice_id:invoice.id,p_transaction_hash:String(event.hash),p_blockchain_event_id:String(event.eventId),p_received_amount_raw:String(event.amount)});
  if(error) throw error;
  if(data?.ok && !data.already_paid) {
    try { await bot.telegram.sendMessage(invoice.telegram_id,`✅ ANV deposit confirmed!\n\nNetwork: ${invoice.network}\nCredited: ${invoice.credit_anv} ANV\nTransaction: ${event.hash}`); } catch {}
  }
}
async function findBscBlockAt(timestampSeconds, latestBlock) {
  let low = latestBlock > 500000n ? latestBlock - 500000n : 0n;
  let high = latestBlock;
  const target = BigInt(Math.floor(timestampSeconds));
  while (low < high) {
    const mid = (low + high) / 2n;
    const block = await bscRpc('eth_getBlockByNumber', ['0x' + mid.toString(16), false]);
    if (!block?.timestamp) throw new Error('Could not locate BSC invoice start block');
    if (BigInt(block.timestamp) < target) low = mid + 1n;
    else high = mid;
  }
  return low;
}
async function scanBep20Deposits(invoices) {
  if(!depositCfg.bscRpc) throw new Error('BSC_RPC_URL is not configured');
  let matched = 0;
  let scannedLogs = 0;
  const chainId=String(await bscRpc('eth_chainId')).toLowerCase();
  if(chainId!=='0x38') throw new Error('BSC_RPC_URL is not connected to BNB Smart Chain mainnet');
  const latest=BigInt(await bscRpc('eth_blockNumber'));
  // Keep the existing 3-confirmation policy; scan only blocks behind the tip.
  const safe=latest-3n;if(safe<=0n)return;
  if(bscScanCursor===null) {
    if(!invoices.length) bscScanCursor=safe+1n;
    else {
      const invoiceTimes=invoices.map(x=>Math.floor(new Date(x.created_at).getTime()/1000)).filter(Number.isFinite);
      const earliest=invoiceTimes.length?Math.min(...invoiceTimes):Math.floor(Date.now()/1000)-86400;
      bscScanCursor=await findBscBlockAt(earliest,latest);
    }
  }
  if(bscScanCursor>safe)return;
  const topics=[TRANSFER_TOPIC,null,toHexAddress(depositCfg.bep20Address)];
  for(let cursor=bscScanCursor;cursor<=safe;cursor+=5000n) {
    const end=cursor+4999n<safe?cursor+4999n:safe;
    const logs=await bscRpc('eth_getLogs',[{address:depositCfg.usdtBep20Contract,fromBlock:'0x'+cursor.toString(16),toBlock:'0x'+end.toString(16),topics}]);
    scannedLogs += (logs || []).length;
    const blockTimes=new Map();
    for(const log of logs||[]) {
      const amount=rawToBigInt(log.data);const tx=log.transactionHash;const eventId=`bsc:${log.transactionHash}:${log.logIndex}`;
      const blockNumber=String(log.blockNumber||'');
      if(!blockTimes.has(blockNumber)) {
        const block=await bscRpc('eth_getBlockByNumber',[blockNumber,false]);
        blockTimes.set(blockNumber,block?.timestamp?Number(BigInt(block.timestamp)):null);
      }
      const timestamp=blockTimes.get(blockNumber);
      if(!Number.isFinite(timestamp)||timestamp<=0) continue;
      // Match the exact raw token amount AND ensure the transfer happened
      // after the specific invoice was created; never pick a stale invoice.
      const inv=invoices.find(x=>x.network==='USDT_BEP20'&&
        rawToBigInt(x.expected_amount_raw)===amount&&
        Number.isFinite(Date.parse(x.created_at||''))&&
        timestamp*1000>=Date.parse(x.created_at||''));
      if(inv) { await creditMatchedInvoice(inv,{hash:tx,eventId,amount:amount.toString(),timestamp}); matched++; }
    }
  }
  bscScanCursor=safe+1n;
  return { invoices: invoices.length, logs: scannedLogs, matched, safeBlock: safe.toString() };
}
async function scanTonGramDeposits(invoices) {
  const tonInvoices = invoices.filter(x => x.network === 'GRAM_TON');
  if (!tonInvoices.length) return { invoices: 0, transactions: 0, matched: 0, skipped: true };
  if (!depositCfg.tonApiKey) throw new Error('TONCENTER_API_KEY is not configured');

  const invoiceTimes = tonInvoices.map(x => Math.floor(Date.parse(x.created_at || '') / 1000))
    .filter(x => Number.isFinite(x) && x > 0);
  if (!invoiceTimes.length) throw new Error('No valid GRAM invoice creation timestamps were found');
  const result = await tonGet('transactions', {
    account: depositCfg.gramAddress,
    start_utime: Math.min(...invoiceTimes),
    limit: 1000,
    sort: 'desc'
  });

  const expectedWallet = normalizeTonAddress(depositCfg.gramAddress);
  if (!expectedWallet) throw new Error('GRAM_TON_ADDRESS is not a valid TON address');
  const transactions = result.transactions || [];
  let matched = 0;

  for (const tx of transactions) {
    const description = tx.description || {};
    if (description.aborted === true || description.compute_ph?.success === false ||
        description.action?.success === false) continue;
    const msg = tx.in_msg || {};
    if (!msg.source || !msg.destination || msg.bounced === true) continue;

    const timestamp = Number(tx.now ?? tx.utime ?? tx.timestamp ?? msg.created_at);
    if (!Number.isFinite(timestamp) || timestamp <= 0) continue;
    const txAccount = normalizeTonAddress(tx.account);
    const destination = normalizeTonAddress(msg.destination);
    if (txAccount !== expectedWallet || destination !== expectedWallet) continue;

    const amount = rawToBigInt(msg.value);
    const hash = tx.hash || tx.transaction_id?.hash;
    const txLt = String(tx.lt || tx.transaction_id?.lt || '');
    const invoice = tonInvoices.find(x => rawToBigInt(x.expected_amount_raw) === amount &&
      timestamp * 1000 >= Date.parse(x.created_at || ''));

    if (invoice && hash) {
      await creditMatchedInvoice(invoice, {
        hash, eventId: `ton-gram:${hash}:${txLt}`,
        amount: amount.toString(), timestamp
      });
      matched++;
    } else if (hash && tonInvoices.some(x => timestamp * 1000 >= Date.parse(x.created_at || ''))) {
      console.warn('[DEPOSIT SCANNER][GRAM TON] Transfer found but no exact pending invoice matched:', {
        hash, receivedRaw: amount.toString(), expectedRawAmounts: tonInvoices.map(x => x.expected_amount_raw)
      });
    }
  }
  return { invoices: tonInvoices.length, transactions: transactions.length, matched };
}

async function scanTonUsdtDeposits(invoices) {
  const usdtInvoices = invoices.filter(x => x.network === 'USDT_TON');
  if (!usdtInvoices.length) return { invoices: 0, transfers: 0, matched: 0, skipped: true };
  if (!depositCfg.tonApiKey) throw new Error('TONCENTER_API_KEY is not configured');

  const result = await tonGet('jetton/transfers', {
    owner_address: depositCfg.tonAddress,
    jetton_master: depositCfg.usdtTonMaster,
    direction: 'in', limit: 100, sort: 'desc'
  });
  const transfers = result.jetton_transfers || [];
  let matched = 0;

  for (const transfer of transfers) {
    if (transfer.transaction_aborted) continue;
    const timestamp = Number(transfer.transaction_now ?? transfer.transaction_utime ??
      transfer.utime ?? transfer.now ?? transfer.created_at);
    if (!Number.isFinite(timestamp) || timestamp <= 0) continue;
    const amount = rawToBigInt(transfer.amount);
    const hash = transfer.transaction_hash;
    const invoice = usdtInvoices.find(x => rawToBigInt(x.expected_amount_raw) === amount &&
      timestamp * 1000 >= Date.parse(x.created_at || ''));
    if (invoice && hash) {
      await creditMatchedInvoice(invoice, {
        hash,
        eventId: `ton-usdt:${hash}:${transfer.transaction_lt || transfer.query_id || ''}`,
        amount: amount.toString(), timestamp
      });
      matched++;
    }
  }
  return { invoices: usdtInvoices.length, transfers: transfers.length, matched };
}

async function runDepositScanner() {
  if (depositScanBusy) {
    console.warn('[DEPOSIT SCANNER] Previous scan is still running; skipping overlapping cycle.');
    return;
  }
  depositScanBusy = true;
  const startedAt = Date.now();

  try {
    const now = new Date().toISOString();
    const { data: expiredRows, error: expireError } = await supabase
      .from('anv_deposit_invoices').update({ status: 'expired' })
      .in('status', ['pending', 'cancelled']).lte('expires_at', now).select('id');
    if (expireError) throw expireError;

    const { data: invoices, error } = await supabase
      .from('anv_deposit_invoices')
      .select('id,telegram_id,network,expected_amount_raw,credit_anv,created_at')
      .eq('status', 'pending').gt('expires_at', new Date().toISOString()).limit(500);
    if (error) throw error;

    const active = invoices || [];
    const counts = {
      GRAM_TON: active.filter(x => x.network === 'GRAM_TON').length,
      USDT_TON: active.filter(x => x.network === 'USDT_TON').length,
      USDT_BEP20: active.filter(x => x.network === 'USDT_BEP20').length
    };
    console.log('[DEPOSIT SCANNER] Cycle started', {
      activeInvoices: active.length, expiredThisCycle: expiredRows?.length || 0,
      networks: counts, TONCENTER_API_KEY: Boolean(depositCfg.tonApiKey),
      BSC_RPC_URL: Boolean(depositCfg.bscRpc)
    });

    const jobs = [
      ['GRAM TON', () => scanTonGramDeposits(active)],
      ['USDT TON', () => scanTonUsdtDeposits(active)],
      ['USDT BEP20', () => scanBep20Deposits(active.filter(x => x.network === 'USDT_BEP20'))]
    ];
    const outcomes = await Promise.all(jobs.map(async ([name, scan]) => {
      try {
        const stats = await scan();
        if (stats?.skipped) console.log(`[DEPOSIT SCANNER][${name}] IDLE — no pending invoices`);
        else console.log(`[DEPOSIT SCANNER][${name}] OK`, stats);
        return { name, ok: true, skipped: Boolean(stats?.skipped) };
      } catch (scanError) {
        console.error(`[DEPOSIT SCANNER][${name}] FAILED`, scanError?.message || scanError);
        return { name, ok: false, error: scanError?.message || String(scanError) };
      }
    }));

    console.log('[DEPOSIT SCANNER] Cycle finished', {
      durationMs: Date.now() - startedAt,
      successful: outcomes.filter(x => x.ok && !x.skipped).map(x => x.name),
      idle: outcomes.filter(x => x.skipped).map(x => x.name),
      failed: outcomes.filter(x => !x.ok).map(x => ({ network: x.name, error: x.error }))
    });
  } catch (error) {
    console.error('[DEPOSIT SCANNER] Cycle failed:', error?.message || error);
  } finally {
    depositScanBusy = false;
  }
}

console.log('[DEPOSIT SCANNER] Scheduler enabled: GRAM TON, USDT TON, USDT BEP20; interval=4000ms.');
setTimeout(() => {
  runDepositScanner();
  setInterval(runDepositScanner, 4000);
}, 1000);

// ANV transaction history.
app.get('/api/anv/history', requireMiniApp, async (req, res) => {
  try {
    const [txResult, depositResult, swapResult, usdtWithdrawResult, gramWithdrawResult] = await Promise.all([
      supabase.from('anv_transactions').select('id, amount, transaction_type, source, description, created_at').eq('telegram_id', req.telegramUser.id).order('created_at',{ascending:false}).limit(50),
      supabase.from('anv_deposit_invoices').select('id, credit_anv, network, asset, status, created_at, paid_at, transaction_hash').eq('telegram_id',req.telegramUser.id).order('created_at',{ascending:false}).limit(30),
      supabase.from('anv_swap_transactions').select('id, anv_amount, usdt_amount, destination_asset, created_at').eq('telegram_id',req.telegramUser.id).order('created_at',{ascending:false}).limit(30),
      supabase.from('withdrawals').select('id,amount,status,created_at,payment_method').eq('telegram_id',req.telegramUser.id).order('created_at',{ascending:false}).limit(30),
      supabase.from('gram_wallet_withdrawals').select('id,amount,status,created_at').eq('telegram_id',req.telegramUser.id).order('created_at',{ascending:false}).limit(30)
    ]);
    if(txResult.error)throw txResult.error;
    const combined=[...(txResult.data||[])];
    if(!depositResult.error) for(const x of depositResult.data||[]) if(x.status!=='paid') combined.push({id:'deposit-'+x.id,amount:x.credit_anv,transaction_type:x.status==='pending'?'pending':x.status==='cancelled'?'cancelled':'expired',source:'Buy ANV · '+x.network,description:'Buy ANV deposit '+x.status,created_at:x.created_at});
    if(!swapResult.error) for(const x of swapResult.data||[]) combined.push({id:'swap-'+x.id,amount:x.anv_amount,transaction_type:'debit',source:'ANV Swap',description:`${x.anv_amount} ANV → ${String(x.destination_asset||'USDT').toUpperCase()}`,created_at:x.created_at});
    if(!usdtWithdrawResult.error) for(const x of usdtWithdrawResult.data||[]) combined.push({id:'usdt-withdraw-'+x.id,amount:Number(x.amount||0)/1000000,asset:'USDT',transaction_type:String(x.status||'pending').toLowerCase(),source:'USDT withdrawal',description:'USDT withdrawal request',created_at:x.created_at});
    if(!gramWithdrawResult.error) for(const x of gramWithdrawResult.data||[]) combined.push({id:'gram-withdraw-'+x.id,amount:Number(x.amount||0),asset:'GRAM',transaction_type:String(x.status||'pending').toLowerCase(),source:'GRAM withdrawal',description:'GRAM withdrawal request',created_at:x.created_at});
    combined.sort((a,b)=>new Date(b.created_at)-new Date(a.created_at));
    res.set('Cache-Control','no-store');
    return res.json({transactions:combined.slice(0,100)});
  } catch (error) {
    console.error('ANV history error:', error);
    return res.status(500).json({
      error: 'Could not load ANV history'
    });
  }
});

// ANV referrals.
app.get('/api/anv/referrals', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);

    const [
      usersResult,
      rewardsResult,
      referralReward
    ] = await Promise.all([
      supabase
        .from('users')
        .select('telegram_id, username, first_name, created_at')
        .eq('referred_by', telegramId)
        .order('created_at', { ascending: false })
        .limit(500),

      supabase
        .from('anv_transactions')
        .select('amount')
        .eq('telegram_id', telegramId)
        .eq('source', 'referral')
        .eq('transaction_type', 'credit')
        .limit(10000),

      getAnvSetting('referral_reward', 0)
    ]);

    if (usersResult.error) throw usersResult.error;
    if (rewardsResult.error) throw rewardsResult.error;

    const totalRewards = (rewardsResult.data || []).reduce(
      (sum, item) => sum + Number(item.amount || 0),
      0
    );

    const referrals = (usersResult.data || []).map(user => ({
      telegram_id: user.telegram_id,
      username: user.username,
      first_name: user.first_name,
      joined_at: user.created_at
    }));

    res.set('Cache-Control', 'no-store');

    return res.json({
      total_referrals: referrals.length,
      anv_earned: totalRewards,
      reward_per_referral: referralReward,
      referral_link: botUsername
        ? `https://t.me/${botUsername}?start=ref_${telegramId}`
        : null,
      referrals
    });
  } catch (error) {
    console.error('ANV referral error:', error);
    return res.status(500).json({
      error: 'Could not load ANV referral statistics'
    });
  }
});

// Group join task status.
app.get('/api/tasks/status', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('join_tasks')
      .select('task_id')
      .eq('telegram_id', req.telegramUser.id)
      .eq('task_id', 'main_channel')
      .maybeSingle();

    if (error) throw error;

    res.set('Cache-Control', 'no-store');

    return res.json({
      claimed: Boolean(data),
      task_id: 'main_channel'
    });
  } catch (error) {
    console.error('Task status error:', error);
    return res.status(500).json({
      error: 'Could not load task status'
    });
  }
});

// Legacy USDT referrals and 10% commission history.
app.get('/api/referrals', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);

    const { data: referredUsers, error: usersError } = await supabase
      .from('users')
      .select('telegram_id, username, first_name, created_at')
      .eq('referred_by', telegramId)
      .order('created_at', { ascending: false })
      .limit(500);

    if (usersError) throw usersError;

    const { data: commissions, error: commissionError } = await supabase
      .from('referral_commission_events')
      .select('referred_telegram_id, amount')
      .eq('referrer_telegram_id', telegramId)
      .limit(10000);

    if (commissionError) throw commissionError;

    const commissionMap = new Map();

    for (const item of commissions || []) {
      const id = String(item.referred_telegram_id);

      commissionMap.set(
        id,
        (commissionMap.get(id) || 0) + Number(item.amount || 0)
      );
    }

    const totalCommission = (commissions || []).reduce(
      (sum, item) => sum + Number(item.amount || 0),
      0
    );

    const referrals = (referredUsers || []).map(user => ({
      telegram_id: user.telegram_id,
      username: user.username,
      first_name: user.first_name,
      joined_at: user.created_at,
      commission: commissionMap.get(String(user.telegram_id)) || 0
    }));

    res.set('Cache-Control', 'no-store');

    return res.json({
      total_referrals: referrals.length,
      referral_earnings: totalCommission,
      referral_rate: cfg.referralRate,
      referral_link: botUsername
        ? `https://t.me/${botUsername}?start=ref_${telegramId}`
        : null,
      referrals
    });
  } catch (error) {
    console.error('Referral error:', error);
    return res.status(500).json({
      error: 'Could not load referral statistics'
    });
  }
});

// Verify Telegram group membership and claim the existing one-time USDT reward.
app.post('/api/tasks/join', requireMiniApp, async (req, res) => {
  try {
    const member = await bot.telegram.getChatMember(
      cfg.targetChatId,
      req.telegramUser.id
    );

    if (!['member', 'administrator', 'creator'].includes(member.status)) {
      return res.status(403).json({
        error: 'Join the required channel first'
      });
    }

    const { data, error } = await supabase.rpc('complete_join_task', {
      p_telegram_id: req.telegramUser.id,
      p_task_id: 'main_channel',
      p_reward: cfg.joinReward
    });

    if (error) throw error;

    if (!data || data.ok !== true) {
      return res.status(409).json({
        error: 'Task already completed',
        claimed: true
      });
    }

    return res.json({
      ok: true,
      claimed: true,
      reward: cfg.joinReward,
      reward_usdt: '0.05'
    });
  } catch (error) {
    console.error('Join task error:', error);
    return res.status(500).json({
      error: 'Could not verify membership. Please try again.'
    });
  }
});

// Shared USDT/GRAM withdrawal rules: one request per Bangladesh calendar day,
// and a single $0.01-equivalent first test withdrawal across both assets.
function dhakaDayStartIso() {
  const parts = new Intl.DateTimeFormat('en-CA', {timeZone:'Asia/Dhaka',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date());
  const p = Object.fromEntries(parts.map(x=>[x.type,x.value]));
  return new Date(`${p.year}-${p.month}-${p.day}T00:00:00+06:00`).toISOString();
}
function dhakaDateString() {
  const parts=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Dhaka',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date());
  const p=Object.fromEntries(parts.map(x=>[x.type,x.value])); return `${p.year}-${p.month}-${p.day}`;
}
async function reserveDailyWithdrawalSlot(telegramId) {
  const {data,error}=await supabase.rpc('reserve_anv_withdrawal_daily_slot',{p_telegram_id:Number(telegramId),p_withdrawal_date:dhakaDateString()});
  if(error) throw error; return data===true;
}
async function releaseDailyWithdrawalSlot(telegramId) {
  const {error}=await supabase.rpc('release_anv_withdrawal_daily_slot',{p_telegram_id:Number(telegramId),p_withdrawal_date:dhakaDateString()});
  if(error) console.error('Could not release daily withdrawal slot:',error.message);
}
async function getWithdrawalHistoryState(telegramId) {
  const [u,g] = await Promise.all([
    supabase.from('withdrawals').select('id,status,created_at').eq('telegram_id',telegramId).order('created_at',{ascending:false}).limit(1),
    supabase.from('gram_wallet_withdrawals').select('id,status,created_at').eq('telegram_id',telegramId).order('created_at',{ascending:false}).limit(1)
  ]);
  if(u.error) throw u.error; if(g.error) throw g.error;
  const latest=[...(u.data||[]),...(g.data||[])].sort((a,b)=>new Date(b.created_at)-new Date(a.created_at))[0]||null;
  const dayStart=dhakaDayStartIso();
  const [ut,gt] = await Promise.all([
    supabase.from('withdrawals').select('id,status,created_at').eq('telegram_id',telegramId).gte('created_at',dayStart).limit(1),
    supabase.from('gram_wallet_withdrawals').select('id,status,created_at').eq('telegram_id',telegramId).gte('created_at',dayStart).limit(1)
  ]);
  if(ut.error) throw ut.error; if(gt.error) throw gt.error;
  const today=[...(ut.data||[]),...(gt.data||[])].sort((a,b)=>new Date(b.created_at)-new Date(a.created_at))[0]||null;
  const [ua,ga,up,gp] = await Promise.all([
    supabase.from('withdrawals').select('id').eq('telegram_id',telegramId).eq('status','approved').limit(1),
    supabase.from('gram_wallet_withdrawals').select('id').eq('telegram_id',telegramId).in('status',['approved','paid']).limit(1),
    supabase.from('withdrawals').select('id,amount,status').eq('telegram_id',telegramId).eq('status','pending').limit(1),
    supabase.from('gram_wallet_withdrawals').select('id,amount,status').eq('telegram_id',telegramId).eq('status','pending').limit(1)
  ]);
  for(const q of [ua,ga,up,gp]) if(q.error) throw q.error;
  const pending=[...(up.data||[]),...(gp.data||[])][0]||null;
  return {latest,today,pending,hasApproved:Boolean((ua.data||[]).length||(ga.data||[]).length)};
}
async function getUserWithdrawalMinimum(telegramId) {
  const state=await getWithdrawalHistoryState(telegramId);
  return state.hasApproved ? 500000 : 10000;
}

// Return the user's current pending USDT withdrawal, if any.
async function getPendingUserWithdrawal(telegramId) {
  const { data, error } = await supabase
    .from('withdrawals')
    .select('id, amount, status, created_at')
    .eq('telegram_id', telegramId)
    .eq('status', 'pending')
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) throw error;
  return data || null;
}

app.get('/api/withdrawal/pending', requireMiniApp, async (req, res) => {
  try {
    const pending = await getPendingUserWithdrawal(req.telegramUser.id);
    res.set('Cache-Control', 'no-store');
    return res.json({ pending: Boolean(pending), withdrawal: pending });
  } catch (error) {
    console.error('Pending withdrawal lookup error:', error);
    return res.status(500).json({ error: 'Could not check pending withdrawal.' });
  }
});

// Authenticated UI helper: tells each user their current USDT withdrawal minimum.
app.get('/api/withdrawal/minimum', requireMiniApp, async (req, res) => {
  try {
    const state=await getWithdrawalHistoryState(req.telegramUser.id);
    const minimum=state.hasApproved?500000:10000;
    let gramPrice=0; try { gramPrice=await getGramUsdPrice(); } catch {}
    res.set('Cache-Control', 'no-store');
    return res.json({ minimum_withdrawal: minimum, first_withdrawal: !state.hasApproved, submitted_today: Boolean(state.today), gram_usd_price: gramPrice, gram_trial_amount: 0.01 });
  } catch (error) {
    console.error('Withdrawal minimum lookup error:', error);
    return res.status(500).json({ error: 'Could not load withdrawal minimum.' });
  }
});

// USDT withdrawal: reserve/deduct the requested balance immediately; approval must not deduct it again. Rejection refunds the reserved amount.
app.post('/api/withdraw', requireMiniApp, async (req, res) => {
  try {
    // Server-side guard: do not accept another request while one is pending.
    const withdrawalState=await getWithdrawalHistoryState(req.telegramUser.id);
    if(withdrawalState.pending) return res.status(409).json({error:'Your previous withdrawal is still awaiting review.'});
    if(withdrawalState.today) return res.status(429).json({error:'You have already submitted a withdrawal today. Please try again tomorrow.'});

    const amount = Number(req.body.amount);

    const method = String(req.body.method || '')
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, '');

    const details = String(req.body.details || '').trim();

    const userMinimum = await getUserWithdrawalMinimum(req.telegramUser.id);

    // First withdrawal minimum is $0.01; users may request a higher amount.
    // After the first approval, the minimum becomes $0.50.
    // First withdrawal is fixed at exactly $0.01; after first approval, minimum is $0.50 and amount is editable.
    if (!Number.isSafeInteger(amount) || (userMinimum === 10000 ? amount !== 10000 : amount < userMinimum)) {
      return res.status(400).json({
        error: userMinimum === 10000
          ? 'Your first test withdrawal must be exactly $0.01 USDT.'
          : `Your current minimum withdrawal is $${(userMinimum / 1000000).toFixed(2)} USDT.`
      });
    }

    if (!method.includes('USDT') || !method.includes('BEP20')) {
      return res.status(400).json({
        error: 'Only USDT on BNB Smart Chain (BEP20) is supported.'
      });
    }

    if (!validBep20Address(details)) {
      return res.status(400).json({
        error: 'Enter a valid 42-character BNB Smart Chain address.'
      });
    }

    const slotReserved=await reserveDailyWithdrawalSlot(req.telegramUser.id);
    if(!slotReserved) return res.status(429).json({error:'You have already submitted a withdrawal today. Please try again tomorrow.'});
    const { data, error } = await supabase.rpc('create_withdrawal_request_only', {
      p_telegram_id: req.telegramUser.id,
      p_amount: amount,
      p_method: 'USDT (BNB Smart Chain BEP20)',
      p_details: details,
      p_minimum: userMinimum
    });

    if (error) { await releaseDailyWithdrawalSlot(req.telegramUser.id); throw error; }

    if (!data || !data.ok) {
      await releaseDailyWithdrawalSlot(req.telegramUser.id);
      const messages = {
        invalid: 'Invalid withdrawal details.',
        pending: 'You already have a withdrawal request pending. Please wait until Admin approves or rejects it.',
        balance: 'Insufficient balance.'
      };

      return res.status(400).json({
        error: messages[data?.reason] || 'Withdrawal could not be created.'
      });
    }

    const user = req.telegramUser;
    const amountUsdt = (amount / 1000000).toFixed(2);

    const requestUserName = escapeTelegramText(user.first_name || 'User');
    const requestUsername = user.username ? ` (@${escapeTelegramText(user.username)})` : '';
    const adminMessage =
      `🔔 NEW WITHDRAWAL REQUEST\n\n` +
      `👤 User: ${requestUserName}${requestUsername}\n` +
      `🆔 Telegram ID: ${user.id}\n` +
      `💰 Amount: $${amountUsdt} USDT\n` +
      `🌐 Network: BNB Smart Chain (BEP20)\n` +
      `💳 Wallet Address:\n${details}\n\n` +
      `📌 Status: PENDING\n` +
      `🧾 Request ID:\n${data.id}`;

    let adminNotified = false;

    try {
      await bot.telegram.sendMessage(
        cfg.adminId,
        adminMessage,
        {
          // Telegram's native Copy Text button copies the complete BEP20 address.
          // Existing Approve / Reject actions are kept unchanged.
          reply_markup: {
            inline_keyboard: [
              [{ text: '📋 COPY WALLET ADDRESS', copy_text: { text: details } }],
              [
                { text: '✅ Approve', callback_data: `wd_approve_${data.id}` },
                { text: '❌ Reject + Refund', callback_data: `wd_reject_${data.id}` }
              ]
            ]
          }
        }
      );

      adminNotified = true;
    } catch (notifyError) {
      console.error('Admin notification failed:', notifyError);
    }

    return res.json({
      ok: true,
      withdrawal_id: data.id,
      admin_notified: adminNotified
    });
  } catch (error) {
    console.error('Legacy USDT withdrawal error:', error);
    return res.status(500).json({
      error: 'Could not create withdrawal'
    });
  }
});

// ANV withdrawal request. SQL RPC reserves ANV before creating request.
app.post('/api/anv/withdraw', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);
    const amount = Number(req.body.amount);
    const method = String(req.body.method || '').trim().toUpperCase();
    const address = String(
      req.body.address || req.body.details || ''
    ).trim();

    if (
      !Number.isSafeInteger(amount) ||
      amount < cfg.anvMinimumWithdrawal
    ) {
      return res.status(400).json({
        error: `Minimum ANV withdrawal is ${cfg.anvMinimumWithdrawal.toLocaleString('en-US')} ANV.`
      });
    }

    let dbMethod;

    if (['USDT_BEP20', 'USDT', 'USDT (BEP20)'].includes(method)) {
      dbMethod = 'USDT_BEP20';

      if (!validBep20Address(address)) {
        return res.status(400).json({
          error: 'Enter a valid BNB Smart Chain BEP20 wallet address.'
        });
      }
    } else if (['GRAM_TON', 'GRAM', 'GRAM (TON)'].includes(method)) {
      dbMethod = 'GRAM_TON';

      if (!validTonAddress(address)) {
        return res.status(400).json({
          error: 'Enter a valid TON wallet address.'
        });
      }
    } else {
      return res.status(400).json({
        error: 'Choose USDT BEP20 or GRAM TON.'
      });
    }

    const { data, error } = await supabase.rpc(
      'create_anv_withdrawal',
      {
        p_telegram_id: telegramId,
        p_amount: amount,
        p_method: dbMethod,
        p_address: address
      }
    );

    if (error) throw error;

    if (!data || data.ok !== true) {
      const messages = {
        invalid_request: 'Invalid withdrawal request.',
        pending_request: 'You already have a pending or approved ANV withdrawal.',
        insufficient_balance: 'Insufficient ANV balance.'
      };

      return res.status(400).json({
        ok: false,
        reason: data?.reason || 'request_failed',
        error: messages[data?.reason] || 'Could not create ANV withdrawal.'
      });
    }

    const user = req.telegramUser;
    const indicativeUsd = Number(data.indicative_usd || 0).toFixed(2);

    const adminMessage =
      `🔔 NEW ANV WITHDRAWAL REQUEST\n\n` +
      `👤 User: ${escapeTelegramText(user.first_name || 'User')}\n` +
      `🆔 Telegram ID: ${telegramId}\n` +
      `🪙 Amount: ${amount.toLocaleString('en-US')} ANV\n` +
      `💵 Indicative value: $${indicativeUsd}\n` +
      `🌐 Network: ${dbMethod}\n` +
      `💳 Wallet:\n${address}\n\n` +
      `📌 Status: PENDING\n` +
      `🧾 Request ID:\n${data.id}\n\n` +
      `Note: Indicative value is not a guaranteed payout amount.`;

    let adminNotified = false;

    try {
      await bot.telegram.sendMessage(
        cfg.adminId,
        adminMessage,
        Markup.inlineKeyboard([[
          Markup.button.callback('✅ Approve', `anvwd_approve_${data.id}`),
          Markup.button.callback('❌ Reject + Refund', `anvwd_reject_${data.id}`)
        ]])
      );

      adminNotified = true;
    } catch (notifyError) {
      console.error('ANV admin notification failed:', notifyError);
    }

    res.set('Cache-Control', 'no-store');

    return res.json({
      ok: true,
      withdrawal_id: data.id,
      amount,
      indicative_usd: data.indicative_usd,
      status: 'pending',
      admin_notified: adminNotified
    });
  } catch (error) {
    console.error('ANV withdrawal request error:', error);
    return res.status(500).json({
      error: 'Could not create ANV withdrawal request.'
    });
  }
});

// User's ANV withdrawal history.
app.get('/api/anv/withdrawals', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('anv_withdrawals')
      .select('id, amount, payment_method, indicative_usd, payout_amount, payout_currency, status, created_at, processed_at, paid_at')
      .eq('telegram_id', req.telegramUser.id)
      .order('created_at', { ascending: false })
      .limit(30);

    if (error) throw error;

    res.set('Cache-Control', 'no-store');

    return res.json({
      withdrawals: data || []
    });
  } catch (error) {
    console.error('ANV withdrawal history error:', error);
    return res.status(500).json({
      error: 'Could not load ANV withdrawal history.'
    });
  }
});

// Existing legacy USDT withdrawal history.
app.get('/api/withdrawals', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('withdrawals')
      .select('id, amount, payment_method, status, created_at, processed_at')
      .eq('telegram_id', req.telegramUser.id)
      .order('created_at', { ascending: false })
      .limit(30);

    if (error) throw error;

    res.set('Cache-Control', 'no-store');

    return res.json({
      withdrawals: data || []
    });
  } catch (error) {
    console.error('Withdrawal history error:', error);
    return res.status(500).json({
      error: 'Could not load withdrawals'
    });
  }
});

// Telegram bot start and user commands.
// Reply immediately; database registration/referral processing continues in background.
bot.start(async (ctx) => {
  const payload = ctx.startPayload || '';
  const match = payload.match(/^ref_(\d+)$/);
  const welcomeMessage = `🚀 WELCOME TO ANV VERSE! 💎

Your journey to the ANV Universe starts here!

✨ Explore your ANV Coin balance
⛏️ Start mining and earn ANV
🎯 Complete tasks and unlock rewards
👤 Manage your profile and track your progress

🌌 Mine • Earn • Grow

Tap below to open ANV VERSE and start your journey! 💙`;

  try {
    await ctx.reply(
      welcomeMessage,
      {
        reply_markup: Markup.inlineKeyboard([[
          Markup.button.webApp('🚀 OPEN ANV VERSE', cfg.appUrl)
        ]]).reply_markup
      }
    );
  } catch (error) {
    console.error('Start welcome reply error:', error);
    return;
  }

  saveUser(ctx.from, match ? Number(match[1]) : null)
    .catch(error => console.error('Background /start user save error:', error));
});

// Admin-only Telegram commands for the same maintenance flag used by the Mini App.
async function setMaintenanceModeFromBot(ctx, enabled) {
  if (Number(ctx.from?.id) !== cfg.adminId) {
    return ctx.reply('Not authorized.');
  }

  try {
    const { error } = await supabase
      .from('anv_settings')
      .upsert(
        { setting_key: 'maintenance_mode', setting_value: enabled ? '1' : '0' },
        { onConflict: 'setting_key' }
      );
    if (error) throw error;

    // Immediately synchronize both the API guard and admin panel cache.
    maintenanceModeCache = { value: enabled, time: Date.now() };
    return ctx.reply(
      enabled
        ? '🛠️ ANV VERSE maintenance mode is ON. Normal users are blocked; your ADMIN_ID can still access the app.'
        : '✅ ANV VERSE maintenance mode is OFF. Normal users can access the app again.'
    );
  } catch (error) {
    console.error('Telegram maintenance command error:', error);
    return ctx.reply('Could not update maintenance mode. Please check the Supabase anv_settings table.');
  }
}

bot.command('maintenance_on', (ctx) => setMaintenanceModeFromBot(ctx, true));
bot.command('maintenance_off', (ctx) => setMaintenanceModeFromBot(ctx, false));
bot.command('maintenance_status', async (ctx) => {
  if (Number(ctx.from?.id) !== cfg.adminId) {
    return ctx.reply('Not authorized.');
  }
  try {
    const enabled = await getMaintenanceMode(true);
    return ctx.reply(
      enabled
        ? '🟠 Maintenance status: ON — normal users are blocked.'
        : '🟢 Maintenance status: OFF — app is open to everyone.'
    );
  } catch (error) {
    console.error('Telegram maintenance status error:', error);
    return ctx.reply('Could not read maintenance status from Supabase.');
  }
});

bot.command('id', (ctx) => {
  return ctx.reply(`Your Telegram ID: ${ctx.from.id}`);
});

bot.command('menu', (ctx) => {
  return ctx.reply(
    'Open ANV Verse:',
    Markup.inlineKeyboard([[
      Markup.button.webApp('🚀 Open ANV Verse', cfg.appUrl)
    ]])
  );
});

// Admin: list legacy USDT pending withdrawals.
bot.command('withdrawals', async (ctx) => {
  if (ctx.from.id !== cfg.adminId) {
    return ctx.reply('Not authorized.');
  }

  const { data, error } = await supabase
    .from('withdrawals')
    .select('id, telegram_id, amount, payment_method, payment_details, status')
    .eq('status', 'pending')
    .order('created_at', { ascending: true })
    .limit(10);

  if (error) {
    console.error(error);
    return ctx.reply('Could not load withdrawals.');
  }

  if (!data?.length) {
    return ctx.reply('No pending withdrawals.');
  }

  for (const item of data) {
    await ctx.reply(
      `🔔 WITHDRAWAL REQUEST\n\n` +
      `🧾 ID: ${item.id}\n` +
      `👤 User ID: ${item.telegram_id}\n` +
      `💰 Amount: $${(Number(item.amount) / 1000000).toFixed(2)} USDT\n` +
      `🌐 Network: ${item.payment_method}\n` +
      `💳 Wallet:\n${item.payment_details}\n` +
      `📌 Status: ${item.status.toUpperCase()}`,
      Markup.inlineKeyboard([[
        Markup.button.callback('✅ Approve', `wd_approve_${item.id}`),
        Markup.button.callback('❌ Reject + Refund', `wd_reject_${item.id}`)
      ]])
    );
  }
});

// Admin: list pending ANV withdrawals.
bot.command('anvwithdrawals', async (ctx) => {
  if (ctx.from.id !== cfg.adminId) {
    return ctx.reply('Not authorized.');
  }

  const { data, error } = await supabase
    .from('anv_withdrawals')
    .select('id, telegram_id, amount, payment_method, payment_address, indicative_usd, status')
    .eq('status', 'pending')
    .order('created_at', { ascending: true })
    .limit(15);

  if (error) {
    console.error('ANV pending list error:', error);
    return ctx.reply('Could not load ANV withdrawals.');
  }

  if (!data?.length) {
    return ctx.reply('No pending ANV withdrawals.');
  }

  for (const item of data) {
    await ctx.reply(
      `🔔 ANV WITHDRAWAL\n\n` +
      `🧾 ID: ${item.id}\n` +
      `👤 User ID: ${item.telegram_id}\n` +
      `🪙 Amount: ${Number(item.amount).toLocaleString('en-US')} ANV\n` +
      `💵 Indicative: $${Number(item.indicative_usd).toFixed(2)}\n` +
      `🌐 Network: ${item.payment_method}\n` +
      `💳 Wallet:\n${item.payment_address}\n` +
      `📌 Status: ${item.status.toUpperCase()}`,
      Markup.inlineKeyboard([[
        Markup.button.callback('✅ Approve', `anvwd_approve_${item.id}`),
        Markup.button.callback('❌ Reject + Refund', `anvwd_reject_${item.id}`)
      ]])
    );
  }
});

// Admin: legacy USDT approve/reject callback.
bot.action(/^wd_(approve|reject)_([0-9a-f-]{36})$/i, async (ctx) => {
  if (ctx.from.id !== cfg.adminId) {
    return ctx.answerCbQuery('Not authorized', {
      show_alert: true
    });
  }

  try {
    const approve = ctx.match[1] === 'approve';
    const id = ctx.match[2];

    // Read the original request details before processing it, so the
    // approved admin message can retain the full payout receipt.
    const { data: withdrawal, error: lookupError } = await supabase
      .from('withdrawals')
      .select('id, telegram_id, amount, payment_method, payment_details, created_at')
      .eq('id', id)
      .maybeSingle();

    if (lookupError) throw lookupError;
    if (!withdrawal) {
      return ctx.answerCbQuery('Withdrawal request not found.', { show_alert: true });
    }

    const { data, error } = await supabase.rpc(
      'process_withdrawal_deduct_on_approval',
      {
        p_id: id,
        p_admin: cfg.adminId,
        p_approve: approve,
        p_authorized_admin: cfg.adminId
      }
    );

    if (error) throw error;

    if (!data || !data.ok) {
      return ctx.answerCbQuery(
        data?.reason || 'Could not process'
      );
    }

    if (approve) {
      const telegramId = String(withdrawal.telegram_id || '');
      let displayName = 'User';
      try {
        const chat = await bot.telegram.getChat(Number(telegramId));
        displayName = [chat.first_name, chat.last_name].filter(Boolean).join(' ') || 'User';
      } catch (profileError) {
        console.warn('Could not load withdrawal user profile:', profileError.message);
      }

      const maskedId = telegramId.length > 2
        ? telegramId.replace(/\d(?=\d{2})/g, '•')
        : telegramId;
      const wallet = String(withdrawal.payment_details || '');
      const maskedWallet = wallet.length > 16
        ? `${wallet.slice(0, 8)}…${wallet.slice(-6)}`
        : wallet;
      const method = String(withdrawal.payment_method || 'USDT (BEP20)');
      const asset = /usdt/i.test(method) || /bep.?20|bnb|smart chain/i.test(method)
        ? 'USDT (BEP20)'
        : method;
      const amountUsdt = (Number(withdrawal.amount || 0) / 1000000).toFixed(2);
      const approvedReceipt =
        `✅ WITHDRAWAL APPROVED\n` +
        `━━━━━━━━━━━━━━━━━━\n` +
        `👤 User: ${displayName}\n` +
        `🆔 ID: ${maskedId}\n` +
        `💵 Amount: $${amountUsdt}\n` +
        `🪙 Asset: ${asset}\n` +
        `📬 Wallet: ${maskedWallet}\n` +
        `━━━━━━━━━━━━━━━━━━\n` +
        `🚀 Open ANV Verse: https://t.me/Adeearnbot`;

      // Keep the bot link as normal message text so it can be selected/copied,
      // instead of rendering it as a URL button that users may forward/share.
      await ctx.editMessageText(approvedReceipt);
    } else {
      await ctx.editMessageText(
        `❌ WITHDRAWAL REJECTED + REFUNDED\n━━━━━━━━━━━━━━━━━━\n🧾 ID: ${id}`
      );
    }

    await ctx.answerCbQuery('Done');
  } catch (error) {
    console.error('Legacy admin action error:', error);
    await ctx.answerCbQuery('Action failed', {
      show_alert: true
    });
  }
});

// Admin: list pending separate GRAM-wallet withdrawals.
bot.command('gramwithdrawals', async (ctx) => {
  if(ctx.from.id!==cfg.adminId) return ctx.reply('Not authorized.');
  const {data,error}=await supabase.from('gram_wallet_withdrawals').select('id,telegram_id,amount,indicative_usd,payment_address').eq('status','pending').order('created_at',{ascending:true}).limit(20);
  if(error){console.error('GRAM withdrawal list error:',error);return ctx.reply('Could not load GRAM withdrawals.');}
  if(!data?.length)return ctx.reply('No pending GRAM wallet withdrawals.');
  for(const x of data) await ctx.reply(`💎 GRAM WALLET WITHDRAWAL\n\nID: ${x.id}\nUser: ${x.telegram_id}\nAmount: ${Number(x.amount).toFixed(9)} GRAM\nIndicative: $${Number(x.indicative_usd).toFixed(4)}\nTON Wallet:\n${x.payment_address}`,Markup.inlineKeyboard([[Markup.button.callback('✅ Approve',`gramwd_approve_${x.id}`),Markup.button.callback('❌ Reject + Refund',`gramwd_reject_${x.id}`)]]));
});

bot.action(/^gramwd_(approve|reject)_([0-9a-f-]{36})$/i, async (ctx) => {
  if(ctx.from.id!==cfg.adminId)return ctx.answerCbQuery('Not authorized',{show_alert:true});
  try {
    const approve=ctx.match[1]==='approve',id=ctx.match[2];
    const {data:request,error:lookupError}=await supabase.from('gram_wallet_withdrawals').select('id,telegram_id,amount,indicative_usd,payment_address').eq('id',id).maybeSingle();
    if(lookupError)throw lookupError;
    if(!request)return ctx.answerCbQuery('Withdrawal request not found.',{show_alert:true});
    const {data,error}=await supabase.rpc('process_gram_wallet_withdrawal',{p_id:id,p_admin:cfg.adminId,p_approve:approve,p_authorized_admin:cfg.adminId});
    if(error)throw error;
    if(!data?.ok)return ctx.answerCbQuery(data?.reason||'Could not process request.',{show_alert:true});
    const telegramId=String(request.telegram_id||data.telegram_id||'');
    let displayName='User';
    try { const chat=await bot.telegram.getChat(Number(telegramId)); displayName=[chat.first_name,chat.last_name].filter(Boolean).join(' ')||'User'; if(chat.username)displayName+=' (@'+chat.username+')'; } catch(e){ console.warn('Could not load GRAM withdrawal user profile:',e.message); }
    const maskedId=telegramId.length>2?telegramId.replace(/\d(?=\d{2})/g,'•'):telegramId;
    const wallet=String(request.payment_address||'');
    const maskedWallet=wallet.length>16?`${wallet.slice(0,8)}…${wallet.slice(-6)}`:wallet;
    const receipt=approve
      ? `✅ WITHDRAWAL APPROVED\n━━━━━━━━━━━━━━━━━━\n👤 User: ${displayName}\n🆔 ID: ${maskedId}\n💎 Amount: ${Number(request.amount).toFixed(9)} GRAM\n🪙 Asset: GRAM (TON)\n📬 Wallet: ${maskedWallet}\n━━━━━━━━━━━━━━━━━━\n🚀 Open ANV Verse: https://t.me/Adeearnbot`
      : `❌ WITHDRAWAL REJECTED + REFUNDED\n━━━━━━━━━━━━━━━━━━\n👤 User: ${displayName}\n🆔 ID: ${maskedId}\n💎 Amount: ${Number(request.amount).toFixed(9)} GRAM\n🪙 Asset: GRAM (TON)\n🧾 ID: ${id}`;
    await ctx.editMessageText(receipt);
    try { await bot.telegram.sendMessage(Number(telegramId),approve?`✅ Your GRAM withdrawal has been approved.\nRequest: ${id}\nPayout is still pending.`:`❌ Your GRAM withdrawal was rejected. ${Number(request.amount).toFixed(9)} GRAM has been returned to your GRAM wallet.\nRequest: ${id}`); } catch(e){console.warn('GRAM withdrawal user notification failed:',e.message)}
    return ctx.answerCbQuery(approve?'Approved.':'Rejected and refunded.');
  } catch(e){console.error('GRAM withdrawal admin action error:',e);return ctx.answerCbQuery('Action failed. Check server logs.',{show_alert:true});}
});

// Admin: ANV approve/reject callback.
// Approval is not payout; rejection refunds ANV.
bot.action(/^anvwd_(approve|reject)_([0-9a-f-]{36})$/i, async (ctx) => {
  if (ctx.from.id !== cfg.adminId) {
    return ctx.answerCbQuery('Not authorized', {
      show_alert: true
    });
  }

  try {
    const action = ctx.match[1].toLowerCase();
    const id = ctx.match[2];
    const approve = action === 'approve';

    const { data, error } = await supabase.rpc(
      'process_anv_withdrawal',
      {
        p_id: id,
        p_admin: cfg.adminId,
        p_action: approve ? 'approve' : 'reject',
        p_authorized_admin: cfg.adminId,
        p_payout_amount: null,
        p_payout_currency: null
      }
    );

    if (error) throw error;

    if (!data || data.ok !== true) {
      return ctx.answerCbQuery(
        data?.reason || 'Could not process request.',
        { show_alert: true }
      );
    }

    await ctx.editMessageText(
      `ANV Withdrawal ${approve
        ? 'APPROVED — payout is still pending.'
        : 'REJECTED — ANV balance refunded.'}\n\n` +
      `Request ID: ${id}\n` +
      `User ID: ${data.telegram_id}\n` +
      `Amount: ${Number(data.amount).toLocaleString('en-US')} ANV`
    );

    try {
      await bot.telegram.sendMessage(
        data.telegram_id,
        approve
          ? `✅ Your ANV withdrawal request has been approved.\n\n` +
            `Request ID: ${id}\n` +
            `Payout has not been marked as paid yet.`
          : `❌ Your ANV withdrawal request was rejected.\n\n` +
            `${Number(data.amount).toLocaleString('en-US')} ANV has been returned to your balance.\n` +
            `Request ID: ${id}`
      );
    } catch (notifyError) {
      console.error('ANV user notification failed:', notifyError);
    }

    await ctx.answerCbQuery(
      approve ? 'Approved.' : 'Rejected and refunded.'
    );
  } catch (error) {
    console.error('ANV admin action error:', error);

    await ctx.answerCbQuery(
      'Action failed. Check server logs.',
      { show_alert: true }
    );
  }
});

// Mark request paid only AFTER actual on-chain payout has been sent.
// Usage: /anvpaid UUID AMOUNT USDT OR /anvpaid UUID AMOUNT GRAM
bot.command('anvpaid', async (ctx) => {
  if (ctx.from.id !== cfg.adminId) {
    return ctx.reply('Not authorized.');
  }

  try {
    const parts = String(ctx.message?.text || '')
      .trim()
      .split(/\s+/);

    if (parts.length !== 4) {
      return ctx.reply(
        'Usage:\n' +
        '/anvpaid UUID AMOUNT USDT\n' +
        '/anvpaid UUID AMOUNT GRAM\n\n' +
        'Use only after sending the actual payout.'
      );
    }

    const id = parts[1];
    const payoutAmount = Number(parts[2]);
    const currency = parts[3].toUpperCase();

    if (
      !/^[0-9a-f-]{36}$/i.test(id) ||
      !Number.isFinite(payoutAmount) ||
      payoutAmount <= 0 ||
      !['USDT', 'GRAM'].includes(currency)
    ) {
      return ctx.reply('Invalid command values.');
    }

    const { data: request, error: lookupError } = await supabase
      .from('anv_withdrawals')
      .select('id, telegram_id, payment_method, status, amount')
      .eq('id', id)
      .maybeSingle();

    if (lookupError) throw lookupError;

    if (!request) {
      return ctx.reply('Withdrawal request not found.');
    }

    const expectedCurrency =
      request.payment_method === 'USDT_BEP20'
        ? 'USDT'
        : 'GRAM';

    if (currency !== expectedCurrency) {
      return ctx.reply(
        `This request requires ${expectedCurrency} payout.`
      );
    }

    const { data, error } = await supabase.rpc(
      'process_anv_withdrawal',
      {
        p_id: id,
        p_admin: cfg.adminId,
        p_action: 'paid',
        p_authorized_admin: cfg.adminId,
        p_payout_amount: payoutAmount,
        p_payout_currency: currency
      }
    );

    if (error) throw error;

    if (!data || data.ok !== true) {
      return ctx.reply(
        `Could not mark paid: ${data?.reason || 'unknown error'}`
      );
    }

    await ctx.reply(
      `✅ ANV WITHDRAWAL MARKED PAID\n\n` +
      `Request: ${id}\n` +
      `User: ${request.telegram_id}\n` +
      `ANV: ${Number(request.amount).toLocaleString('en-US')}\n` +
      `Payout: ${payoutAmount} ${currency}`
    );

    try {
      await bot.telegram.sendMessage(
        request.telegram_id,
        `🎉 Your ANV withdrawal has been marked as PAID.\n\n` +
        `Payout: ${payoutAmount} ${currency}\n` +
        `Request ID: ${id}`
      );
    } catch (notifyError) {
      console.error('ANV paid notification failed:', notifyError);
    }
  } catch (error) {
    console.error('ANV paid command error:', error);

    return ctx.reply(
      'Could not mark withdrawal as paid. Check server logs.'
    );
  }
});

bot.catch((error) => {
  console.error('Telegram bot error:', error);
});

// Start the HTTP API first so Render always detects the bound web port.
const server = app.listen(cfg.port, '0.0.0.0', () => {
  console.log(`Server listening on port ${cfg.port}`);
});

// Start Telegram bot using the existing long-polling setup.
(async () => {
  try {
    const me = await bot.telegram.getMe();
    botUsername = me.username || '';

    try {
      await bot.telegram.setChatMenuButton({
        menuButton: {
          type: 'web_app',
          text: 'Open ANV Verse',
          web_app: { url: cfg.appUrl }
        }
      });
      console.log('Telegram Menu Button configured');
    } catch (menuError) {
      console.error('Telegram Menu Button setup failed:', menuError);
    }

    await bot.launch();

    console.log(
      `Telegram bot started${botUsername ? ` as @${botUsername}` : ''}`
    );
  } catch (error) {
    console.error('Telegram bot launch failed:', error);
    console.error(
      'HTTP API remains online. Telegram bot polling is unavailable until the 409 conflict is resolved.'
    );
  }
})();

process.once('SIGINT', () => {
  try { bot.stop('SIGINT'); } catch {}
  server.close();
});

process.once('SIGTERM', () => {
  try { bot.stop('SIGTERM'); } catch {}
  server.close();
});
