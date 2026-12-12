import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import { Telegraf, Markup } from 'telegraf';
import { createClient } from '@supabase/supabase-js';

// ANV VERSE API — existing ANV, Monetag and legacy USDT flows preserved.

const required = [
  'BOT_TOKEN',
  'ADMIN_ID',
  'APP_URL',
  'SUPABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY'
];

for (const key of required) {
  if (!process.env[key]) throw new Error(`Missing environment variable: ${key}`);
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

  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

app.use(express.json({ limit: '100kb' }));
app.use(express.static('public'));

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

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const user = JSON.parse(params.get('user') || '{}');
    return user.id && Number.isSafeInteger(Number(user.id)) ? user : null;
  } catch {
    return null;
  }
}

function requireMiniApp(req, res, next) {
  const user = verifyTelegramInitData(req.headers['x-telegram-init-data']);

  if (!user) {
    return res.status(401).json({ error: 'Telegram authentication failed' });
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
    anvSettingCache.set(key, { value: fallback, time: Date.now() });
    return fallback;
  }

  const value = Number(data.setting_value);
  const result = Number.isFinite(value) ? value : fallback;

  anvSettingCache.set(key, { value: result, time: Date.now() });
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

async function saveUser(user, referralId = null) {
  const telegramId = Number(user.id);
  if (!isValidTelegramId(telegramId)) throw new Error('Invalid Telegram user ID');

  const { data: existing, error: existingError } = await supabase
    .from('users')
    .select('telegram_id, referred_by')
    .eq('telegram_id', telegramId)
    .maybeSingle();

  if (existingError) throw existingError;

  const validReferral =
    isValidTelegramId(referralId) && Number(referralId) !== telegramId;

  const row = {
    telegram_id: telegramId,
    username: user.username || null,
    first_name: user.first_name || null
  };

  if (!existing && validReferral) row.referred_by = Number(referralId);

  const { error: upsertError } = await supabase
    .from('users')
    .upsert(row, { onConflict: 'telegram_id', ignoreDuplicates: true });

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

    if (error) console.error('ANV referral credit error:', error);
  }
}

const adProviders = [
  { id: 'monetag', enabled: adsEnabled, configured: Boolean(monetag.secret) },
  { id: 'adsterra', enabled: false, configured: false },
  { id: 'propellerads', enabled: false, configured: false },
  { id: 'ad-maven', enabled: false, configured: false },
  { id: 'hilltopads', enabled: false, configured: false }
];

// Monetag secure session.
app.post('/api/monetag/session', requireMiniApp, async (req, res) => {
  try {
    if (!adsEnabled) {
      return res.status(503).json({ error: 'Rewarded ads are currently disabled.' });
    }

    const requestedPurpose = String(req.body?.purpose || 'reward');
    const purpose = ['start_mining', 'collect_mining'].includes(requestedPurpose)
      ? 'mining'
      : requestedPurpose;

    if (!['reward', 'popup_reward', 'mining'].includes(purpose)) {
      return res.status(400).json({ error: 'Invalid ad purpose.' });
    }

    const telegramId = Number(req.telegramUser.id);
    const ymid = `anv_${crypto.randomBytes(24).toString('hex')}`;
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

    const { error } = await supabase.from('monetag_ad_sessions').insert({
      ymid,
      telegram_id: telegramId,
      zone_id: monetag.zoneId,
      purpose,
      expires_at: expiresAt
    });

    if (error) throw error;

    res.set('Cache-Control', 'no-store');
    return res.json({ ok: true, ymid, purpose, expires_at: expiresAt });
  } catch (error) {
    console.error('Monetag session creation error:', error);
    return res.status(500).json({ error: 'Could not prepare a secure ad session.' });
  }
});

// Monetag postback.
app.get('/api/monetag/postback', async (req, res) => {
  try {
    const secret = String(req.query.secret || '');
    const ymid = String(req.query.ymid || '');
    const eventType = String(req.query.event_type || 'valued');

    if (!monetag.secret || secret !== monetag.secret || !ymid) {
      return res.status(403).send('forbidden');
    }

    const { data: session, error } = await supabase
      .from('monetag_ad_sessions')
      .select('*')
      .eq('ymid', ymid)
      .maybeSingle();

    if (error) throw error;
    if (!session) return res.status(404).send('session_not_found');
    if (session.rewarded_at) return res.status(200).send('already_rewarded');

    if (new Date(session.expires_at).getTime() < Date.now()) {
      return res.status(200).send('expired');
    }

    if (eventType !== 'valued') {
      return res.status(200).send('event_not_rewardable');
    }

    if (session.purpose === 'mining') {
      const { data: result, error: miningError } = await supabase.rpc(
        'anv_collect_mining_with_ad',
        { p_telegram_id: session.telegram_id, p_ymid: ymid }
      );

      if (miningError) throw miningError;
      if (!result?.ok) return res.status(200).send('mining_not_rewarded');
    } else {
      const today = new Date().toISOString().slice(0, 10);

      const { count, error: countError } = await supabase
        .from('monetag_reward_events')
        .select('*', { count: 'exact', head: true })
        .eq('telegram_id', session.telegram_id)
        .eq('purpose', session.purpose)
        .gte('created_at', `${today}T00:00:00.000Z`);

      if (countError) throw countError;
      if (count >= monetag.dailyLimit) {
        return res.status(200).send('daily_limit_reached');
      }

      const { error: accountError } = await supabase.rpc('anv_credit_reward', {
        p_telegram_id: session.telegram_id,
        p_amount: monetag.reward,
        p_source: session.purpose,
        p_reference_id: ymid
      });

      if (accountError) throw accountError;
    }

    const { error: eventError } = await supabase
      .from('monetag_reward_events')
      .insert({
        ymid,
        telegram_id: session.telegram_id,
        event_type: eventType,
        purpose: session.purpose
      });

    if (eventError && eventError.code !== '23505') throw eventError;

    const { error: updateError } = await supabase
      .from('monetag_ad_sessions')
      .update({ rewarded_at: new Date().toISOString() })
      .eq('ymid', ymid)
      .is('rewarded_at', null);

    if (updateError) throw updateError;
    return res.status(200).send('ok');
  } catch (error) {
    console.error('Monetag postback error:', error);
    return res.status(500).send('server_error');
  }
});

// Configuration.
app.get('/api/config', requireMiniApp, async (req, res) => {
  try {
    const miningReward = await getAnvSetting('mining_reward', 10);
    const dailyReward = await getAnvSetting('daily_reward', 2);
    const referralReward = await getAnvSetting('referral_reward', 10);

    res.set('Cache-Control', 'no-store');

    return res.json({
      ok: true,
      app_name: 'ANV VERSE',
      bot_username: botUsername,
      minimum_withdrawal: cfg.minimumWithdrawal / 1_000_000,
      join_reward: cfg.joinReward / 1_000_000,
      referral_rate: cfg.referralRate,
      anv_mining_reward: miningReward,
      anv_daily_reward: dailyReward,
      anv_referral_reward: referralReward,
      anv_minimum_withdrawal: cfg.anvMinimumWithdrawal,
      anv_swap_enabled: cfg.anvSwapEnabled,
      anv_swap_rate: 2000,
      anv_withdraw_enabled: true,
      monetag_enabled: adsEnabled,
      monetag_zone_id: monetag.zoneId,
      monetag_reward: monetag.reward,
      monetag_daily_limit: monetag.dailyLimit,
      ad_providers: adProviders
    });
  } catch (error) {
    console.error('Config error:', error);
    return res.status(500).json({ error: 'Could not load configuration.' });
  }
});

// Authentication.
app.post('/api/auth', requireMiniApp, async (req, res) => {
  try {
    const user = req.telegramUser;
    const startParam = String(req.body?.start_param || '');
    const match = startParam.match(/^ref_(\d+)$/);
    await saveUser(user, match ? Number(match[1]) : null);
    return res.json({ ok: true, user });
  } catch (error) {
    console.error('Auth error:', error);
    return res.status(500).json({ error: 'Authentication failed.' });
  }
});

// Main account.
app.get('/api/me', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);

    const [{ data: user, error: userError },
      { data: withdrawals, error: withdrawalError },
      { data: tasks, error: tasksError }] = await Promise.all([
      supabase.from('users').select('*').eq('telegram_id', telegramId).maybeSingle(),
      supabase.from('withdrawals').select('*').eq('telegram_id', telegramId)
        .order('created_at', { ascending: false }).limit(10),
      supabase.from('join_tasks').select('*').eq('telegram_id', telegramId)
    ]);

    if (userError) throw userError;
    if (withdrawalError) throw withdrawalError;
    if (tasksError) throw tasksError;

    return res.json({
      ok: true,
      user,
      withdrawals: withdrawals || [],
      tasks: tasks || []
    });
  } catch (error) {
    console.error('Me endpoint error:', error);
    return res.status(500).json({ error: 'Could not load account.' });
  }
});

// ANV account.
app.get('/api/anv/me', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);
    await ensureAnvAccount(telegramId);

    const [{ data: account, error: accountError },
      { data: transactions, error: transactionError },
      { data: sessions, error: sessionError }] = await Promise.all([
      supabase.from('anv_accounts').select('*').eq('telegram_id', telegramId).single(),
      supabase.from('anv_transactions').select('*').eq('telegram_id', telegramId)
        .order('created_at', { ascending: false }).limit(20),
      supabase.from('anv_mining_sessions').select('*').eq('telegram_id', telegramId)
        .order('created_at', { ascending: false }).limit(5)
    ]);

    if (accountError) throw accountError;
    if (transactionError) throw transactionError;
    if (sessionError) throw sessionError;

    return res.json({
      ok: true,
      account,
      transactions: transactions || [],
      mining_sessions: sessions || []
    });
  } catch (error) {
    console.error('ANV me error:', error);
    return res.status(500).json({ error: 'Could not load ANV account.' });
  }
});

// Start mining.
app.post('/api/anv/mining/start', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase.rpc('anv_start_mining', {
      p_telegram_id: Number(req.telegramUser.id)
    });
    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('Start mining error:', error);
    return res.status(500).json({ error: 'Could not start mining.' });
  }
});

// Collect mining.
app.post('/api/anv/mining/collect', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase.rpc('anv_collect_mining', {
      p_telegram_id: Number(req.telegramUser.id)
    });
    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('Collect mining error:', error);
    return res.status(500).json({ error: 'Could not collect mining reward.' });
  }
});

// Daily reward.
app.post('/api/anv/daily', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase.rpc('anv_claim_daily', {
      p_telegram_id: Number(req.telegramUser.id)
    });
    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('Daily reward error:', error);
    return res.status(500).json({ error: 'Could not claim daily reward.' });
  }
});

// ANV swap.
app.post('/api/anv/swap', requireMiniApp, async (req, res) => {
  try {
    if (!cfg.anvSwapEnabled) {
      return res.status(403).json({ error: 'ANV swap is disabled.' });
    }

    const amount = Math.floor(Number(req.body?.amount));
    if (!Number.isSafeInteger(amount) || amount < cfg.anvMinimumWithdrawal) {
      return res.status(400).json({
        error: `Minimum swap is ${cfg.anvMinimumWithdrawal} ANV.`
      });
    }

    const { data, error } = await supabase.rpc('anv_swap_to_usdt', {
      p_telegram_id: Number(req.telegramUser.id),
      p_amount: amount,
      p_rate_micro_usdt: cfg.anvSwapMicroUsdtPerCoin
    });

    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('ANV swap error:', error);
    return res.status(500).json({ error: 'Swap failed.' });
  }
});

// USDT withdrawal request — manual admin payout.
app.post('/api/withdraw', requireMiniApp, async (req, res) => {
  try {
    const amount = Math.round(Number(req.body?.amount) * 1_000_000);
    const wallet = String(req.body?.wallet || '').trim();

    if (!Number.isSafeInteger(amount) || amount < cfg.minimumWithdrawal) {
      return res.status(400).json({ error: 'Minimum withdrawal is $0.20 USDT.' });
    }

    if (!validBep20Address(wallet)) {
      return res.status(400).json({ error: 'Enter a valid BEP20 wallet address.' });
    }

    const { data, error } = await supabase.rpc('request_withdrawal', {
      p_telegram_id: Number(req.telegramUser.id),
      p_amount: amount,
      p_wallet: wallet
    });

    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('Withdrawal request error:', error);
    return res.status(500).json({ error: 'Could not submit withdrawal.' });
  }
});

// Sponsor tasks: available tasks.
app.get('/api/sponsor/tasks', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);

    const { data, error } = await supabase
      .from('sponsor_tasks')
      .select('id,owner_telegram_id,title,target_url,total_views,completed_views,total_cost,status,created_at')
      .eq('status', 'active')
      .neq('owner_telegram_id', telegramId)
      .order('created_at', { ascending: false })
      .limit(100);

    if (error) throw error;

    const availableTasks = (data || []).filter(
      task => Number(task.completed_views) < Number(task.total_views)
    );

    return res.json({ ok: true, tasks: availableTasks });
  } catch (error) {
    console.error('Sponsor tasks list error:', error);
    return res.status(500).json({ error: 'Could not load sponsor tasks.' });
  }
});

// Sponsor tasks: owner's tasks.
app.get('/api/sponsor/my-tasks', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('sponsor_tasks')
      .select('*')
      .eq('owner_telegram_id', Number(req.telegramUser.id))
      .order('created_at', { ascending: false })
      .limit(100);

    if (error) throw error;

    return res.json({ ok: true, tasks: data || [] });
  } catch (error) {
    console.error('My sponsor tasks error:', error);
    return res.status(500).json({ error: 'Could not load your tasks.' });
  }
});

// Create sponsor task: 5 ANV per view, minimum 250 views.
app.post('/api/sponsor/tasks', requireMiniApp, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const url = String(req.body?.url || '').trim();
    const views = Math.floor(Number(req.body?.views));

    if (title.length < 2 || title.length > 100) {
      return res.status(400).json({ error: 'Task title must be 2–100 characters.' });
    }

    if (!/^https?:\/\/\S+$/i.test(url)) {
      return res.status(400).json({ error: 'Enter a valid sponsor URL.' });
    }

    if (!Number.isInteger(views) || views < 250 || views > 1000000) {
      return res.status(400).json({ error: 'Minimum task views are 250.' });
    }

    const { data, error } = await supabase.rpc('sponsor_create_task', {
      p_owner: Number(req.telegramUser.id),
      p_title: title,
      p_url: url,
      p_views: views
    });

    if (error) throw error;
    if (!data?.ok) {
      return res.status(400).json({
        error: data?.reason || 'Could not create sponsor task.',
        ...data
      });
    }

    return res.json(data);
  } catch (error) {
    console.error('Create sponsor task error:', error);
    return res.status(500).json({ error: 'Could not create sponsor task.' });
  }
});

// Click sponsor task — each user gets only one counted view and 5 ANV.
app.post('/api/sponsor/tasks/:id/click', requireMiniApp, async (req, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isSafeInteger(taskId) || taskId <= 0) {
      return res.status(400).json({ error: 'Invalid task ID.' });
    }

    const { data, error } = await supabase.rpc('sponsor_click_task', {
      p_task_id: taskId,
      p_viewer: Number(req.telegramUser.id)
    });

    if (error) throw error;
    if (!data?.ok) {
      return res.status(400).json({
        error: data?.reason || 'Could not record task click.',
        ...data
      });
    }

    return res.json(data);
  } catch (error) {
    console.error('Sponsor click error:', error);
    return res.status(500).json({ error: 'Could not record sponsor click.' });
  }
});

// Cancel sponsor task and refund unused views.
app.post('/api/sponsor/tasks/:id/cancel', requireMiniApp, async (req, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isSafeInteger(taskId) || taskId <= 0) {
      return res.status(400).json({ error: 'Invalid task ID.' });
    }

    const { data, error } = await supabase.rpc('sponsor_cancel_task', {
      p_owner: Number(req.telegramUser.id),
      p_task_id: taskId
    });

    if (error) throw error;
    if (!data?.ok) {
      return res.status(400).json({
        error: data?.reason || 'Could not cancel task.',
        ...data
      });
    }

    return res.json(data);
  } catch (error) {
    console.error('Cancel sponsor task error:', error);
    return res.status(500).json({ error: 'Could not cancel sponsor task.' });
  }
});

// Legacy join task verification.
app.post('/api/task/join', requireMiniApp, async (req, res) => {
  try {
    const telegramId = Number(req.telegramUser.id);
    const taskId = String(req.body?.task_id || '');

    if (!taskId) return res.status(400).json({ error: 'Task ID required.' });

    const { data, error } = await supabase.rpc('complete_join_task', {
      p_telegram_id: telegramId,
      p_task_id: taskId
    });

    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('Join task error:', error);
    return res.status(500).json({ error: 'Could not complete join task.' });
  }
});

// Legacy USDT balance.
app.get('/api/balance', requireMiniApp, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('users')
      .select('balance,total_earned')
      .eq('telegram_id', Number(req.telegramUser.id))
      .maybeSingle();

    if (error) throw error;
    return res.json({ ok: true, balance: data?.balance || 0, total_earned: data?.total_earned || 0 });
  } catch (error) {
    console.error('Balance error:', error);
    return res.status(500).json({ error: 'Could not load balance.' });
  }
});

// Admin withdrawal listing.
app.get('/api/admin/withdrawals', requireMiniApp, async (req, res) => {
  try {
    if (Number(req.telegramUser.id) !== cfg.adminId) {
      return res.status(403).json({ error: 'Admin only.' });
    }

    const { data, error } = await supabase
      .from('withdrawals')
      .select('*')
      .eq('status', 'pending')
      .order('created_at', { ascending: true })
      .limit(100);

    if (error) throw error;
    return res.json({ ok: true, withdrawals: data || [] });
  } catch (error) {
    console.error('Admin withdrawals error:', error);
    return res.status(500).json({ error: 'Could not load withdrawals.' });
  }
});

// Admin approves or rejects withdrawal. Actual payout remains manual.
app.post('/api/admin/withdrawals/:id', requireMiniApp, async (req, res) => {
  try {
    if (Number(req.telegramUser.id) !== cfg.adminId) {
      return res.status(403).json({ error: 'Admin only.' });
    }

    const action = String(req.body?.action || '');
    if (!['approve', 'reject'].includes(action)) {
      return res.status(400).json({ error: 'Invalid action.' });
    }

    const { data, error } = await supabase.rpc('admin_process_withdrawal', {
      p_withdrawal_id: Number(req.params.id),
      p_admin_id: cfg.adminId,
      p_action: action
    });

    if (error) throw error;
    return res.json(data || { ok: false });
  } catch (error) {
    console.error('Admin withdrawal process error:', error);
    return res.status(500).json({ error: 'Could not process withdrawal.' });
  }
});

// Health check.
app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'ANV Verse API' });
});

// Telegram bot commands.
bot.start(async (ctx) => {
  try {
    const payload = String(ctx.startPayload || '');
    const match = payload.match(/^ref_(\d+)$/);
    const referralId = match ? Number(match[1]) : null;

    await saveUser(ctx.from, referralId);

    const keyboard = Markup.inlineKeyboard([
      [Markup.button.webApp('🚀 Open ANV VERSE', cfg.appUrl)]
    ]);

    await ctx.reply(
      '🌌 Welcome to ANV VERSE!\n\nMINE · EARN · GROW\n\nOpen the app to start earning ANV.',
      keyboard
    );
  } catch (error) {
    console.error('Bot start error:', error);
    await ctx.reply('Unable to open ANV VERSE right now. Please try again.');
  }
});

bot.command('admin', async (ctx) => {
  if (Number(ctx.from.id) !== cfg.adminId) {
    return ctx.reply('Access denied.');
  }

  return ctx.reply(
    'ANV VERSE Admin\n\nUse the admin panel in the Mini App to review withdrawals.'
  );
});

bot.catch((error) => {
  console.error('Telegram bot error:', error);
});

// Start server and bot.
async function startServer() {
  try {
    const me = await bot.telegram.getMe();
    botUsername = me.username || '';

    await bot.launch();

    app.listen(cfg.port, '0.0.0.0', () => {
      console.log(`ANV VERSE API listening on ${cfg.port}`);
    });
  } catch (error) {
    console.error('Startup error:', error);
    process.exit(1);
  }
}

startServer();

process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));
