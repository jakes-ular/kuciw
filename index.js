if (typeof globalThis.File === 'undefined') {
  globalThis.File = class File {};
}
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const {
  Client,
  GatewayIntentBits,
  EmbedBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  ChannelType,
  PermissionFlagsBits,
  AttachmentBuilder,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  Partials,
  StringSelectMenuBuilder,
} = require('discord.js');

const PORT = process.env.PORT || 3000;
const PUBLIC_URL = process.env.PUBLIC_URL || `http://localhost:${PORT}`;
const ROBLOX_API_KEY = process.env.ROBLOX_API_KEY || 'ganti_secret_key_ini';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const oauthSessions = new Map();
const CONFIG_PATH = path.join(__dirname, 'config.json');

function loadConfig() {
  try {
    if (fs.existsSync(CONFIG_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
      const giveaways = Array.isArray(parsed.giveaways) ? parsed.giveaways : [];
      if (parsed.activeGiveaway && !giveaways.some((g) => g.id === parsed.activeGiveaway.id)) {
        giveaways.push(parsed.activeGiveaway);
      }
      return {
        ticketAdminRoleId: null,
        viewCmd: '!v',
        viewAllowedRoleIds: [],
        giveawaySettings: { rollCmd: '!roll', rerollCmd: '!rel', menuCmd: '!d', allowedRoleIds: [] },
        submissions: [],
        tradingItems: [],
        tradingPosts: [],
        memberCounter: {
          enabled: false,
          memberChannelId: null,
          targetChannelId: null,
          targetCount: 100,
          memberFormat: 'Members: {count}',
          targetFormat: 'Target: {target}',
        },
        translateSettings: {
          welcomeEnabled: true,
          panelChannelId: null,
        },
        userLanguages: {},
        ...parsed,
        giveaways,
      };
    }
  } catch (_) {}
  return {
    ticketAdminRoleId: null,
    viewAllowedRoleIds: [],
    giveawaySettings: { rollCmd: '!roll', rerollCmd: '!rel', menuCmd: '!d', allowedRoleIds: [] },
    giveaways: [],
  };
}

function saveConfig(cfg) {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2));
}

let botConfig = loadConfig();

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.DirectMessages,
  ],
  partials: [Partials.Channel],
});

const app = express();
app.use(express.json({ limit: '10mb' }));

async function isUserAllowedInGuild(userId) {
  const allowed = botConfig.viewAllowedRoleIds || [];
  for (const guild of client.guilds.cache.values()) {
    const member = await guild.members.fetch(userId).catch(() => null);
    if (!member) continue;
    if (allowed.length > 0) {
      if (member.roles.cache.some((r) => allowed.includes(r.id))) return true;
    } else if (member.permissions.has(PermissionFlagsBits.Administrator)) {
      return true;
    }
  }
  return false;
}

function isAdminAuthed(req) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/admin_auth=([^;]+)/);
  if (!match) return false;
  const sid = decodeURIComponent(match[1]);
  const sessions = botConfig.oauthSessions || {};
  const session = sessions[sid];
  if (!session || Date.now() >= session.expiresAt) {
    if (session) {
      delete sessions[sid];
      saveConfig(botConfig);
    }
    return false;
  }
  return true;
}

function requireAdmin(req, res, next) {
  if (!isAdminAuthed(req)) {
    return res.status(401).json({ error: 'Unauthorized: Akses ditolak' });
  }
  next();
}

app.get('/auth/discord', (req, res) => {
  const clientId = process.env.DISCORD_CLIENT_ID || (client.user && client.user.id);
  if (!clientId || !DISCORD_CLIENT_SECRET) {
    return res.status(500).send('DISCORD_CLIENT_ID atau DISCORD_CLIENT_SECRET belum diisi di .env');
  }
  const target = req.query.next === 'trading' ? 'trading' : 'admin';
  const redirectUri = `${PUBLIC_URL}/auth/discord/callback`;
  const url = `https://discord.com/api/oauth2/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=identify&state=${target}`;
  res.redirect(url);
});

app.get('/auth/discord/callback', async (req, res) => {
  const { code, state } = req.query;
  const isTrading = state === 'trading';
  const clientId = process.env.DISCORD_CLIENT_ID || (client.user && client.user.id);
  if (!code || !clientId || !DISCORD_CLIENT_SECRET) {
    return res.redirect(isTrading ? '/trading?denied=1' : '/?denied=1');
  }
  try {
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri: `${PUBLIC_URL}/auth/discord/callback`,
      }),
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) return res.redirect(isTrading ? '/trading?denied=1' : '/?denied=1');

    const userRes = await fetch('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const user = await userRes.json();
    if (!user || !user.id) return res.redirect(isTrading ? '/trading?denied=1' : '/?denied=1');

    if (isTrading) {
      const sid = crypto.randomBytes(24).toString('hex');
      if (!botConfig.tradeSessions) botConfig.tradeSessions = {};
      botConfig.tradeSessions[sid] = {
        userId: user.id,
        userTag: user.global_name || user.username,
        expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000,
      };
      saveConfig(botConfig);
      res.setHeader('Set-Cookie', `trade_auth=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`);
      return res.redirect('/trading');
    }

    const allowed = await isUserAllowedInGuild(user.id);
    if (!allowed) return res.redirect('/?denied=1');

    const sessionId = crypto.randomBytes(24).toString('hex');
    const avatarUrl = user.avatar
      ? `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png`
      : 'https://cdn.discordapp.com/embed/avatars/0.png';
    if (!botConfig.oauthSessions) botConfig.oauthSessions = {};
    botConfig.oauthSessions[sessionId] = {
      userId: user.id,
      userTag: user.global_name || user.username,
      avatarUrl,
      expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000,
    };
    saveConfig(botConfig);
    res.setHeader('Set-Cookie', `admin_auth=${sessionId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`);
    res.redirect('/');
  } catch (_) {
    res.redirect(isTrading ? '/trading?denied=1' : '/?denied=1');
  }
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
app.get('/trading', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'trading.html'));
});

// Ring buffer for recent logs and incoming DMs shown in the web panel
const recentLogs = [];
const dmInbox = [];
function addLog(source, message) {
  const entry = {
    time: new Date().toLocaleTimeString('id-ID', { hour12: false }),
    source,
    message,
  };
  recentLogs.unshift(entry);
  if (recentLogs.length > 50) recentLogs.pop();
}

async function translateText(text, targetLang) {
  const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=${encodeURIComponent(targetLang)}&dt=t&q=${encodeURIComponent(text)}`;
  const res = await fetch(url);
  const data = await res.json();
  if (!Array.isArray(data) || !Array.isArray(data[0])) return text;
  return data[0].map((seg) => seg[0]).join('');
}

function buildLanguageMenuPayload() {
  const embed = new EmbedBuilder()
    .setTitle('🌐 Pilih Bahasa / Auto-Translate')
    .setDescription('Pilih bahasa kamu di bawah ini. Terjemahan hanya dikirim secara privat ke kamu (tidak terlihat oleh orang lain).\n\nKamu juga bisa **Klik Kanan pesan apapun → Apps → Translate** untuk menerjemahkan pesan langsung di channel.')
    .setColor('#5865f2');
  const menu = new StringSelectMenuBuilder()
    .setCustomId('select_user_lang')
    .setPlaceholder('Pilih bahasa terjemahan...')
    .addOptions([
      { label: '🇮🇩 Bahasa Indonesia', value: 'id' },
      { label: '🇬🇧 English', value: 'en' },
      { label: '🇲🇾 Bahasa Melayu', value: 'ms' },
      { label: '🇯🇵 日本語 (Japanese)', value: 'ja' },
      { label: '🇰🇷 한국어 (Korean)', value: 'ko' },
      { label: '🇨🇳 中文 (Chinese)', value: 'zh-CN' },
      { label: '🇪🇸 Español (Spanish)', value: 'es' },
      { label: '🇸🇦 العربية (Arabic)', value: 'ar' },
      { label: '❌ Matikan Auto-Translate', value: 'off' },
    ]);
  return { embeds: [embed], components: [new ActionRowBuilder().addComponents(menu)] };
}

async function syncSlashCommands() {
  const raw = (botConfig.viewCmd || '/1').replace(/^\//, '').toLowerCase().replace(/[^a-z0-9_-]/g, '') || '1';
  for (const guild of client.guilds.cache.values()) {
    await guild.commands.set([
      { name: 'giveaway', description: 'Buka menu giveaway (privat)' },
      { name: 'trading', description: 'Buka Trading Hub (privat)' },
      { name: raw, description: 'Buka Bot Control Panel (privat)' },
      { name: 'Translate', type: 3 },
    ]).catch(() => {});
  }
}

async function updateMemberCounterChannels(guild) {
  const mc = botConfig.memberCounter;
  if (!mc || !mc.enabled || !guild) return;

  const count = guild.memberCount;
  const target = Number(mc.targetCount) || 100;
  const memberName = (mc.memberFormat || 'Members: {count}')
    .replace(/\{count\}/g, count)
    .replace(/\{target\}/g, target);
  const targetName = (mc.targetFormat || 'Target: {target}')
    .replace(/\{count\}/g, count)
    .replace(/\{target\}/g, target);

  if (mc.memberChannelId) {
    const ch = await guild.channels.fetch(mc.memberChannelId).catch(() => null);
    if (ch && ch.name !== memberName) {
      await ch.setName(memberName).catch((e) => addLog('COUNTER ERR', `VC Member: ${e.message}`));
    }
  }
  if (mc.targetChannelId) {
    const ch = await guild.channels.fetch(mc.targetChannelId).catch(() => null);
    if (ch && ch.name !== targetName) {
      await ch.setName(targetName).catch((e) => addLog('COUNTER ERR', `VC Target: ${e.message}`));
    }
  }
}

client.once('clientReady', async () => {
  console.log(`Bot online sebagai ${client.user.tag}`);
  addLog('SYSTEM', `Bot online sebagai ${client.user.tag}`);
  for (const guild of client.guilds.cache.values()) {
    await guild.members.fetch().catch(() => {});
    await updateMemberCounterChannels(guild);
  }
  await syncSlashCommands();
});

client.on('guildMemberAdd', async (member) => {
  addLog('MEMBER', `${member.user.tag} bergabung ke server (Total: ${member.guild.memberCount})`);
  await updateMemberCounterChannels(member.guild);
  if (botConfig.translateSettings && botConfig.translateSettings.welcomeEnabled && !member.user.bot) {
    await member.user.send(buildLanguageMenuPayload()).catch(() => {});
  }
});

client.on('guildMemberRemove', async (member) => {
  addLog('MEMBER', `${member.user.tag} keluar dari server (Total: ${member.guild.memberCount})`);
  await updateMemberCounterChannels(member.guild);
});

client.on('messageCreate', async (message) => {
  if (message.author.bot) return;

  if (!message.guild) {
    const text = message.content || (message.attachments.size ? '[Lampiran]' : '[Kosong]');
    dmInbox.unshift({
      id: message.id,
      time: new Date().toLocaleTimeString('id-ID', { hour12: false }),
      userId: message.author.id,
      userTag: message.author.tag,
      content: text,
      replied: false,
    });
    if (dmInbox.length > 50) dmInbox.pop();
    addLog('DM MASUK', `${message.author.tag}: ${text}`);

    const dmEmbed = new EmbedBuilder()
      .setTitle('Halo! Ada yang bisa kami bantu?')
      .setDescription('Silakan pilih salah satu tombol di bawah ini untuk mengirim **Report Player** atau **Suggestion Game**:')
      .setColor('#5865f2');
    const dmRow = new ActionRowBuilder().addComponents(
      new ButtonBuilder().setCustomId('btn_dm_report').setLabel('🚨 Report Player').setStyle(ButtonStyle.Danger),
      new ButtonBuilder().setCustomId('btn_dm_suggest').setLabel('💡 Suggestion Game').setStyle(ButtonStyle.Success)
    );
    await message.reply({ embeds: [dmEmbed], components: [dmRow] }).catch(() => {});
    return;
  }

    const userLangs = botConfig.userLanguages || {};
    const activeSubs = Object.entries(userLangs).filter(([uid, lang]) => uid !== message.author.id && lang && lang !== 'off');
    if (activeSubs.length > 0 && message.content && !message.content.startsWith('!')) {
      for (const [uid, lang] of activeSubs) {
        try {
          const translated = await translateText(message.content, lang);
          if (translated && translated.toLowerCase() !== message.content.toLowerCase()) {
            const u = await client.users.fetch(uid).catch(() => null);
            if (u) {
              await u.send(`🌐 **#${message.channel.name} | ${message.author.username} (${lang}):**\n${translated}`).catch(() => {});
            }
          }
        } catch (_) {}
      }
    }

  const content = message.content.trim().toLowerCase();
  if (content === '!ping') {
    message.reply('Pong!');
    addLog('DISCORD', `${message.author.tag} -> !ping`);
    return;
  }

  const gs = botConfig.giveawaySettings || { rollCmd: '!roll', rerollCmd: '!rel', menuCmd: '!d', allowedRoleIds: [] };
  const isRoll = gs.rollCmd && content === gs.rollCmd.toLowerCase();
  const isReroll = gs.rerollCmd && content === gs.rerollCmd.toLowerCase();
  const isMenu = (gs.menuCmd || '!d') && content === (gs.menuCmd || '!d').toLowerCase();

  const viewCmd = (botConfig.viewCmd || '!v').toLowerCase();
  if (viewCmd && content === viewCmd) {
    const allowed = botConfig.viewAllowedRoleIds || [];
    message.delete().catch(() => {});
    if (allowed.length > 0 && !message.member.roles.cache.some((r) => allowed.includes(r.id))) {
      const denyMsg = await message.channel.send('Kamu tidak memiliki role yang diizinkan untuk menggunakan `!v`.');
      setTimeout(() => denyMsg.delete().catch(() => {}), 3000);
      return;
    }
    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId('btn_v_menu')
        .setLabel('Buka Control Panel (Privat)')
        .setStyle(ButtonStyle.Primary)
    );
    const promptMsg = await message.channel.send({
      content: 'Klik tombol di bawah untuk membuka Control Panel (otomatis hilang dalam 5 detik):',
      components: [row],
    });
    setTimeout(() => promptMsg.delete().catch(() => {}), 5000);
    return;
  }

  if (isMenu) {
    const allowed = gs.allowedRoleIds || [];
    if (allowed.length > 0 && !message.member.roles.cache.some((r) => allowed.includes(r.id))) {
      message.delete().catch(() => {});
      const denyMsg = await message.channel.send('Kamu tidak memiliki role yang diizinkan untuk mengakses menu giveaway.');
      setTimeout(() => denyMsg.delete().catch(() => {}), 3000);
      return;
    }
    message.delete().catch(() => {});
    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId('btn_gw_menu')
        .setLabel('Buka Menu Giveaway (Privat)')
        .setStyle(ButtonStyle.Primary)
    );
    const promptMsg = await message.channel.send({ content: 'Klik tombol di bawah untuk membuka menu giveaway (otomatis hilang dalam 5 detik):', components: [row] });
    setTimeout(() => promptMsg.delete().catch(() => {}), 5000);
    return;
  }

  if (isRoll || isReroll) {
    const allowed = gs.allowedRoleIds || [];
    if (allowed.length > 0 && !message.member.roles.cache.some((r) => allowed.includes(r.id))) {
      return message.reply('Kamu tidak memiliki role yang diizinkan untuk menjalankan command giveaway ini.');
    }
    if (!botConfig.giveaways || !botConfig.giveaways.length) {
      return message.reply('Tidak ada giveaway aktif saat ini.');
    }
    const targetId = botConfig.giveaways[botConfig.giveaways.length - 1].id;
    if (isRoll) {
      const res = await finishGiveaway(targetId, false);
      return message.reply(res.ok ? `Giveaway di-roll oleh ${message.author}!` : res.error);
    }
    if (isReroll) {
      const res = await rerollGiveaway(targetId);
      return message.reply(res.ok ? `Reroll berhasil oleh ${message.author}!` : res.error);
    }
  }
});

// Handler Tombol, Slash Command & Modal
client.on('interactionCreate', async (interaction) => {
  const slashName = (botConfig.viewCmd || '/1').replace(/^\//, '').toLowerCase().replace(/[^a-z0-9_-]/g, '') || '1';
  if (interaction.isChatInputCommand() && interaction.commandName === slashName) {
    const allowed = botConfig.viewAllowedRoleIds || [];
    if (allowed.length > 0 && !interaction.member.roles.cache.some((r) => allowed.includes(r.id))) {
      return interaction.reply({ content: 'Kamu tidak memiliki izin untuk membuka panel ini.', ephemeral: true });
    }
    const gwCount = (botConfig.giveaways || []).length;
    const embed = new EmbedBuilder()
      .setTitle('🛠️ Bot Control Panel (/1)')
      .setDescription(
        `• **Status Bot:** Online\n• **Giveaway Aktif:** ${gwCount}\n• **Channel Saat Ini:** ${interaction.channel}\n\nKlik tombol di bawah untuk membuka dashboard:`
      )
      .setColor('#5865f2');
    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder().setLabel('🌐 Buka Web Dashboard').setStyle(ButtonStyle.Link).setURL(PUBLIC_URL)
    );
    return interaction.reply({ embeds: [embed], components: [row], ephemeral: true });
  }

  if (interaction.isMessageContextMenuCommand() && interaction.commandName === 'Translate') {
    const targetMsg = interaction.targetMessage;
    const text = targetMsg.content || (targetMsg.embeds[0] && targetMsg.embeds[0].description) || '';
    if (!text) return interaction.reply({ content: 'Tidak ada teks untuk diterjemahkan.', ephemeral: true });
    const lang = (botConfig.userLanguages && botConfig.userLanguages[interaction.user.id]) || 'id';
    if (lang === 'off') {
      return interaction.reply({ content: 'Auto-Translate kamu sedang nonaktif. Pilih bahasa dulu di panel bahasa.', ephemeral: true });
    }
    try {
      const translated = await translateText(text, lang);
      return interaction.reply({
        content: `🌐 **Terjemahan (${lang}):**\n${translated}`,
        ephemeral: true,
      });
    } catch (err) {
      return interaction.reply({ content: `Gagal menerjemahkan: ${err.message}`, ephemeral: true });
    }
  }

  if (interaction.isChatInputCommand() && interaction.commandName === 'trading') {
    const embed = new EmbedBuilder()
      .setTitle('🛒 Trading Hub')
      .setDescription('Klik tombol di bawah ini untuk membuka web Trading Hub, melihat penawaran, dan melakukan trade:')
      .setColor('#3fb950');
    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder().setLabel('🌐 Buka Web Trading').setStyle(ButtonStyle.Link).setURL(`${PUBLIC_URL}/trading`)
    );
    return interaction.reply({ embeds: [embed], components: [row], ephemeral: true });
  }

  if (interaction.isChatInputCommand() && interaction.commandName === 'giveaway') {
    const gs = botConfig.giveawaySettings || { rollCmd: '!roll', rerollCmd: '!rel', menuCmd: '!d', allowedRoleIds: [] };
    const allowed = gs.allowedRoleIds || [];
    if (allowed.length > 0 && !interaction.member.roles.cache.some((r) => allowed.includes(r.id))) {
      return interaction.reply({ content: 'Kamu tidak memiliki role yang diizinkan.', ephemeral: true });
    }
    const embed = new EmbedBuilder()
      .setTitle('🎉 Menu Giveaway')
      .setDescription(
        `Command cepat:\n• \`${gs.rollCmd}\` — Roll pemenang sekarang\n• \`${gs.rerollCmd}\` — Reroll pemenang\n• \`/giveaway\` atau \`${gs.menuCmd || '!d'}\` — Buka menu ini\n\nAtau gunakan tombol di bawah:`
      )
      .setColor('#a371f7');

    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder().setCustomId('btn_gw_open_modal').setLabel('Buat Giveaway').setStyle(ButtonStyle.Success),
      new ButtonBuilder().setCustomId('btn_gw_cmd_roll').setLabel('Roll Sekarang').setStyle(ButtonStyle.Primary),
      new ButtonBuilder().setCustomId('btn_gw_cmd_reroll').setLabel('Reroll Pemenang').setStyle(ButtonStyle.Secondary)
    );
    return interaction.reply({ embeds: [embed], components: [row], ephemeral: true });
  }

  if (interaction.isStringSelectMenu() && interaction.customId === 'select_user_lang') {
    const lang = interaction.values[0];
    if (!botConfig.userLanguages) botConfig.userLanguages = {};
    if (lang === 'off') {
      delete botConfig.userLanguages[interaction.user.id];
      saveConfig(botConfig);
      return interaction.reply({ content: '❌ Auto-Translate dimatikan untuk akun kamu.', ephemeral: true });
    }
    botConfig.userLanguages[interaction.user.id] = lang;
    saveConfig(botConfig);
    return interaction.reply({
      content: `✅ Bahasa kamu diatur ke **${lang}**. Pesan baru akan diterjemahkan secara privat untuk kamu (atau klik kanan pesan → **Apps → Translate**).`,
      ephemeral: true,
    });
  }

  if (interaction.isStringSelectMenu() && interaction.customId === 'select_trade_item') {
    const itemName = interaction.values[0];
    const modal = new ModalBuilder().setCustomId(`modal_trade_post:${itemName}`).setTitle(`Trade: ${itemName.slice(0, 35)}`);
    modal.addComponents(
      new ActionRowBuilder().addComponents(
        new TextInputBuilder().setCustomId('trade_offer').setLabel('Penawaran / Harga / Dicari').setPlaceholder('Contoh: WTS 100k / WTB Item X').setStyle(TextInputStyle.Short).setRequired(true)
      ),
      new ActionRowBuilder().addComponents(
        new TextInputBuilder().setCustomId('trade_roblox').setLabel('Nickname Roblox Kamu').setStyle(TextInputStyle.Short).setRequired(true)
      ),
      new ActionRowBuilder().addComponents(
        new TextInputBuilder().setCustomId('trade_note').setLabel('Catatan Tambahan (Opsional)').setStyle(TextInputStyle.Paragraph).setRequired(false)
      )
    );
    return interaction.showModal(modal);
  }

  if (interaction.isButton()) {
    if (interaction.customId === 'btn_open_trading') {
      const items = botConfig.tradingItems || [];
      if (!items.length) {
        return interaction.reply({ content: 'Belum ada item trading yang diatur oleh admin di dashboard.', ephemeral: true });
      }
      const menu = new StringSelectMenuBuilder()
        .setCustomId('select_trade_item')
        .setPlaceholder('Pilih item yang mau di-trade...')
        .addOptions(
          items.slice(0, 25).map((it) => {
            const name = typeof it === 'string' ? it : it.name;
            return { label: name, value: name };
          })
        );
      const row = new ActionRowBuilder().addComponents(menu);
      return interaction.reply({ content: 'Pilih item untuk membuat postingan trading:', components: [row], ephemeral: true });
    }
    if (interaction.customId === 'btn_dm_report') {
      const modal = new ModalBuilder().setCustomId('modal_dm_report').setTitle('Form Report Player');
      modal.addComponents(
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('rep_target').setLabel('Nickname Roblox Pelanggar').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('rep_roblox').setLabel('Nickname Roblox Kamu').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('rep_discord').setLabel('Nickname Discord Kamu').setValue(interaction.user.tag).setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('rep_detail').setLabel('Alasan / Kronologi / Link Bukti').setStyle(TextInputStyle.Paragraph).setRequired(true)
        )
      );
      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_dm_suggest') {
      const modal = new ModalBuilder().setCustomId('modal_dm_suggest').setTitle('Form Suggestion Game');
      modal.addComponents(
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('sug_roblox').setLabel('Nickname Roblox Kamu').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('sug_discord').setLabel('Nickname Discord Kamu').setValue(interaction.user.tag).setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('sug_detail').setLabel('Saran / Suggestion untuk Game').setStyle(TextInputStyle.Paragraph).setRequired(true)
        )
      );
      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_create_ticket') {
      const guild = interaction.guild;
      const safeName = interaction.user.username.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16) || 'user';
      const channelName = `ticket-${safeName}`;

      const existing = guild.channels.cache.find((c) => c.name === channelName);
      if (existing) {
        return interaction.reply({
          content: `Kamu sudah punya ticket aktif: ${existing}`,
          ephemeral: true,
        });
      }

      const modal = new ModalBuilder()
        .setCustomId('modal_create_ticket')
        .setTitle('Form Pembuatan Ticket');

      const keperluanInput = new TextInputBuilder()
        .setCustomId('ticket_keperluan')
        .setLabel('Apa keperluan kamu?')
        .setPlaceholder('Contoh: Report Bug / Kendala Topup / Bantuan Akun')
        .setStyle(TextInputStyle.Short)
        .setRequired(true);

      const nickInput = new TextInputBuilder()
        .setCustomId('ticket_nick')
        .setLabel('Nickname Roblox kamu')
        .setPlaceholder('Contoh: Builderman')
        .setStyle(TextInputStyle.Short)
        .setRequired(true);

      const keluhanInput = new TextInputBuilder()
        .setCustomId('ticket_keluhan')
        .setLabel('Apa yang dikeluhkan? (Jelaskan detail)')
        .setPlaceholder('Ceritakan masalah atau keluhan kamu secara lengkap...')
        .setStyle(TextInputStyle.Paragraph)
        .setRequired(true);

      const tambahanInput = new TextInputBuilder()
        .setCustomId('ticket_tambahan')
        .setLabel('Kronologi / Info Tambahan (Opsional)')
        .setPlaceholder('Kapan kejadiannya, di map mana, atau info pendukung lainnya...')
        .setStyle(TextInputStyle.Paragraph)
        .setRequired(false);

      modal.addComponents(
        new ActionRowBuilder().addComponents(keperluanInput),
        new ActionRowBuilder().addComponents(nickInput),
        new ActionRowBuilder().addComponents(keluhanInput),
        new ActionRowBuilder().addComponents(tambahanInput)
      );

      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_join_giveaway') {
      const gw = (botConfig.giveaways || []).find((g) => g.messageId === interaction.message.id);
      if (!gw || gw.ended || Date.now() >= gw.endsAt) {
        return interaction.reply({ content: 'Giveaway ini sudah berakhir.', ephemeral: true });
      }
      if (gw.participants.includes(interaction.user.id)) {
        const leaveRow = new ActionRowBuilder().addComponents(
          new ButtonBuilder()
            .setCustomId('btn_leave_giveaway')
            .setLabel('Keluar Giveaway')
            .setStyle(ButtonStyle.Danger)
        );
        return interaction.reply({
          content: 'Kamu sudah terdaftar di giveaway ini. Ingin keluar dari giveaway?',
          components: [leaveRow],
          ephemeral: true,
        });
      }
      gw.participants.push(interaction.user.id);
      saveConfig(botConfig);

      try {
        const ch = await client.channels.fetch(gw.channelId);
        const msg = await ch.messages.fetch(gw.messageId);
        const updatedEmbed = EmbedBuilder.from(msg.embeds[0]).setDescription(
          `Hadiah: **${gw.prize}**\nPemenang: **${gw.winnerCount}**\nPeserta: **${gw.participants.length}**\nBerakhir: <t:${Math.floor(gw.endsAt / 1000)}:R>`
        );
        await msg.edit({ embeds: [updatedEmbed] });
      } catch (_) {}

      addLog('GIVEAWAY', `${interaction.user.tag} ikut giveaway "${gw.prize}"`);
      return interaction.reply({ content: 'Berhasil masuk ke giveaway! Semoga beruntung 🎉', ephemeral: true });
    }

    if (interaction.customId === 'btn_leave_giveaway') {
      const gw = (botConfig.giveaways || []).find((g) => g.participants.includes(interaction.user.id) && !g.ended);
      if (!gw || gw.ended) {
        return interaction.update({ content: 'Giveaway sudah berakhir.', components: [] });
      }
      gw.participants = gw.participants.filter((id) => id !== interaction.user.id);
      saveConfig(botConfig);

      try {
        const ch = await client.channels.fetch(gw.channelId);
        const msg = await ch.messages.fetch(gw.messageId);
        const updatedEmbed = EmbedBuilder.from(msg.embeds[0]).setDescription(
          `Hadiah: **${gw.prize}**\nPemenang: **${gw.winnerCount}**\nPeserta: **${gw.participants.length}**\nBerakhir: <t:${Math.floor(gw.endsAt / 1000)}:R>`
        );
        await msg.edit({ embeds: [updatedEmbed] });
      } catch (_) {}

      addLog('GIVEAWAY', `${interaction.user.tag} keluar dari giveaway "${gw.prize}"`);
      return interaction.update({ content: 'Kamu telah keluar dari giveaway.', components: [] });
    }

    if (interaction.customId === 'btn_v_menu') {
      const allowed = botConfig.viewAllowedRoleIds || [];
      if (allowed.length > 0 && !interaction.member.roles.cache.some((r) => allowed.includes(r.id))) {
        return interaction.reply({ content: 'Kamu tidak memiliki izin untuk membuka panel ini.', ephemeral: true });
      }
      const gwCount = (botConfig.giveaways || []).length;
      const embed = new EmbedBuilder()
        .setTitle('🛠️ Bot Control Panel (!v)')
        .setDescription(
          `• **Status Bot:** Online\n• **Giveaway Aktif:** ${gwCount}\n• **Channel Saat Ini:** ${interaction.channel}\n\nPilih aksi di bawah ini:`
        )
        .setColor('#5865f2');

      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setLabel('🌐 Buka Web Dashboard').setStyle(ButtonStyle.Link).setURL(PUBLIC_URL)
      );
      return interaction.reply({ embeds: [embed], components: [row], ephemeral: true });
    }

    if (interaction.customId === 'btn_v_plain') {
      const modal = new ModalBuilder().setCustomId('modal_v_plain').setTitle('Kirim Chat Biasa');
      modal.addComponents(
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('v_plain_text').setLabel('Isi Pesan').setStyle(TextInputStyle.Paragraph).setRequired(true)
        )
      );
      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_v_dm') {
      const modal = new ModalBuilder().setCustomId('modal_v_dm').setTitle('Kirim DM (PM) ke Member');
      modal.addComponents(
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('v_dm_user').setLabel('User ID atau Username Discord').setPlaceholder('Contoh: 123456789012345678 atau username').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('v_dm_title').setLabel('Judul Embed (kosongkan jika teks biasa)').setStyle(TextInputStyle.Short).setRequired(false)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('v_dm_body').setLabel('Isi Pesan DM').setStyle(TextInputStyle.Paragraph).setRequired(true)
        )
      );
      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_v_logs') {
      const text = recentLogs.slice(0, 10).map((l) => `\`${l.time}\` **[${l.source}]** ${l.message}`).join('\n') || 'Belum ada log.';
      return interaction.reply({ content: text, ephemeral: true });
    }

    if (interaction.customId === 'btn_v_send_embed') {
      const modal = new ModalBuilder().setCustomId('modal_v_send').setTitle('Kirim Pesan / Embed ke Channel Ini');
      modal.addComponents(
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('v_title').setLabel('Judul Embed (kosongkan jika teks biasa)').setStyle(TextInputStyle.Short).setRequired(false)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('v_content').setLabel('Isi Pesan').setStyle(TextInputStyle.Paragraph).setRequired(true)
        )
      );
      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_v_gw_list') {
      const list = botConfig.giveaways || [];
      if (!list.length) {
        return interaction.reply({ content: 'Belum ada giveaway aktif.', ephemeral: true });
      }
      const text = list
        .map((g, i) => `${i + 1}. **${g.prize}** — ${g.participants.length} peserta | Berakhir <t:${Math.floor(g.endsAt / 1000)}:R>`)
        .join('\n');
      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId('btn_gw_cmd_roll').setLabel('🎲 Roll Sekarang').setStyle(ButtonStyle.Primary),
        new ButtonBuilder().setCustomId('btn_gw_cmd_reroll').setLabel('🔁 Reroll Pemenang').setStyle(ButtonStyle.Secondary)
      );
      return interaction.reply({ content: text, components: [row], ephemeral: true });
    }

    if (interaction.customId === 'btn_v_deploy_ticket') {
      const embed = new EmbedBuilder()
        .setTitle('Pusat Bantuan / Ticket')
        .setDescription('Klik tombol di bawah ini untuk membuat ticket baru dengan staff.')
        .setColor('#5865f2');
      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId('btn_create_ticket').setLabel('Buat Ticket').setStyle(ButtonStyle.Primary)
      );
      await interaction.channel.send({ embeds: [embed], components: [row] });
      addLog('PANEL (!v)', `Kirim Panel Ticket ke #${interaction.channel.name}`);
      return interaction.reply({ content: 'Panel Ticket berhasil dipasang di channel ini!', ephemeral: true });
    }

    if (interaction.customId === 'btn_gw_menu') {
      const gs = botConfig.giveawaySettings || { rollCmd: '!roll', rerollCmd: '!rel', allowedRoleIds: [] };
      const allowed = gs.allowedRoleIds || [];
      if (allowed.length > 0 && !interaction.member.roles.cache.some((r) => allowed.includes(r.id))) {
        return interaction.reply({ content: 'Kamu tidak memiliki role yang diizinkan.', ephemeral: true });
      }

      const embed = new EmbedBuilder()
        .setTitle('🎉 Menu Giveaway')
        .setDescription(
          `Command cepat:\n• \`${gs.rollCmd}\` — Roll pemenang sekarang\n• \`${gs.rerollCmd}\` — Reroll pemenang\n• \`!d\` — Buka menu ini\n\nAtau gunakan tombol di bawah:`
        )
        .setColor('#a371f7');

      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId('btn_gw_open_modal').setLabel('Buat Giveaway').setStyle(ButtonStyle.Success),
        new ButtonBuilder().setCustomId('btn_gw_cmd_roll').setLabel('Roll Sekarang').setStyle(ButtonStyle.Primary),
        new ButtonBuilder().setCustomId('btn_gw_cmd_reroll').setLabel('Reroll Pemenang').setStyle(ButtonStyle.Secondary)
      );

      return interaction.reply({ embeds: [embed], components: [row], ephemeral: true });
    }

    if (interaction.customId === 'btn_gw_open_modal') {
      const modal = new ModalBuilder().setCustomId('modal_create_giveaway').setTitle('Buat Giveaway Baru');
      modal.addComponents(
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('gw_prize').setLabel('Hadiah Giveaway').setPlaceholder('Contoh: Nitro / Robux 500').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('gw_winners').setLabel('Jumlah Pemenang').setValue('1').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('gw_months').setLabel('Durasi: Bulan').setValue('0').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('gw_days').setLabel('Durasi: Hari').setValue('0').setStyle(TextInputStyle.Short).setRequired(true)
        ),
        new ActionRowBuilder().addComponents(
          new TextInputBuilder().setCustomId('gw_duration').setLabel('Durasi: Menit').setValue('10').setStyle(TextInputStyle.Short).setRequired(true)
        )
      );
      return interaction.showModal(modal);
    }

    if (interaction.customId === 'btn_gw_cmd_roll') {
      const res = await finishGiveaway(false);
      return interaction.reply({ content: res.ok ? 'Giveaway berhasil di-roll!' : res.error, ephemeral: true });
    }

    if (interaction.customId === 'btn_gw_cmd_reroll') {
      const res = await rerollGiveaway();
      return interaction.reply({ content: res.ok ? 'Reroll berhasil!' : res.error, ephemeral: true });
    }

    if (interaction.customId === 'btn_claim_ticket') {
      if (
        botConfig.ticketAdminRoleId &&
        !interaction.member.roles.cache.has(botConfig.ticketAdminRoleId)
      ) {
        return interaction.reply({
          content: 'Hanya staff dengan role Admin/Staff Ticket yang bisa meng-claim ticket ini.',
          ephemeral: true,
        });
      }

      const oldEmbed = interaction.message.embeds[0];
      const updatedEmbed = EmbedBuilder.from(oldEmbed)
        .setColor('#3fb950')
        .addFields({ name: 'Ditangani Oleh', value: `${interaction.user}`, inline: true });

      const updatedRow = new ActionRowBuilder().addComponents(
        new ButtonBuilder()
          .setCustomId('btn_claim_ticket')
          .setLabel(`Di-claim oleh ${interaction.user.username}`)
          .setStyle(ButtonStyle.Secondary)
          .setDisabled(true),
        new ButtonBuilder()
          .setCustomId('btn_close_ticket')
          .setLabel('Tutup Ticket')
          .setStyle(ButtonStyle.Danger)
      );

      await interaction.update({ embeds: [updatedEmbed], components: [updatedRow] });
      await interaction.followUp({ content: `Ticket ini sekarang ditangani oleh ${interaction.user}.` });
      addLog('TICKET', `${interaction.user.tag} meng-claim #${interaction.channel.name}`);
      return;
    }

    if (interaction.customId === 'btn_close_ticket') {
      if (
        botConfig.ticketAdminRoleId &&
        !interaction.member.roles.cache.has(botConfig.ticketAdminRoleId)
      ) {
        return interaction.reply({
          content: 'Hanya staff dengan role Admin/Staff Ticket yang bisa menutup ticket ini.',
          ephemeral: true,
        });
      }

      await interaction.reply('Ticket akan ditutup dalam 3 detik...');
      addLog('TICKET', `${interaction.user.tag} menutup #${interaction.channel.name}`);
      setTimeout(() => {
        interaction.channel.delete().catch(() => {});
      }, 3000);
    }
    return;
  }

  if (interaction.isModalSubmit() && interaction.customId.startsWith('modal_trade_post:')) {
    const itemName = interaction.customId.slice('modal_trade_post:'.length);
    const offer = interaction.fields.getTextInputValue('trade_offer').trim();
    const robloxNick = interaction.fields.getTextInputValue('trade_roblox').trim();
    const note = interaction.fields.getTextInputValue('trade_note').trim() || '-';

    const embed = new EmbedBuilder()
      .setTitle(`🛒 Trading: ${itemName}`)
      .setDescription(`Diposting oleh ${interaction.user}`)
      .addFields(
        { name: 'Item', value: itemName, inline: true },
        { name: 'Nickname Roblox', value: robloxNick, inline: true },
        { name: 'Penawaran / Harga', value: offer, inline: false },
        { name: 'Catatan', value: note, inline: false }
      )
      .setColor('#3fb950')
      .setTimestamp();

    if (!botConfig.tradingPosts) botConfig.tradingPosts = [];
    botConfig.tradingPosts.unshift({
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      itemName,
      offer,
      robloxNick,
      discordTag: interaction.user.tag,
      userId: interaction.user.id,
      note,
      createdAt: Date.now(),
    });
    if (botConfig.tradingPosts.length > 200) botConfig.tradingPosts.pop();
    saveConfig(botConfig);

    await interaction.channel.send({ embeds: [embed] });
    addLog('TRADING', `${interaction.user.tag} (${robloxNick}) posting trade ${itemName}`);
    return interaction.reply({ content: `Postingan trading **${itemName}** berhasil dikirim!`, ephemeral: true });
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_dm_report') {
    const target = interaction.fields.getTextInputValue('rep_target').trim();
    const robloxNick = interaction.fields.getTextInputValue('rep_roblox').trim();
    const discordNick = interaction.fields.getTextInputValue('rep_discord').trim();
    const detail = interaction.fields.getTextInputValue('rep_detail').trim();

    if (!botConfig.submissions) botConfig.submissions = [];
    botConfig.submissions.unshift({
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      type: 'report',
      userId: interaction.user.id,
      userTag: interaction.user.tag,
      target,
      robloxNick,
      discordNick,
      detail,
      status: 'pending',
      note: '',
      createdAt: Date.now(),
    });
    saveConfig(botConfig);
    addLog('REPORT', `${interaction.user.tag} melaporkan ${target}`);
    return interaction.reply({ content: '✅ **Report Player** kamu sudah terkirim dan sedang menunggu peninjauan admin!', ephemeral: true });
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_dm_suggest') {
    const robloxNick = interaction.fields.getTextInputValue('sug_roblox').trim();
    const discordNick = interaction.fields.getTextInputValue('sug_discord').trim();
    const detail = interaction.fields.getTextInputValue('sug_detail').trim();

    if (!botConfig.submissions) botConfig.submissions = [];
    botConfig.submissions.unshift({
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      type: 'suggestion',
      userId: interaction.user.id,
      userTag: interaction.user.tag,
      target: '-',
      robloxNick,
      discordNick,
      detail,
      status: 'pending',
      note: '',
      createdAt: Date.now(),
    });
    saveConfig(botConfig);
    addLog('SUGGESTION', `${interaction.user.tag} mengirim saran`);
    return interaction.reply({ content: '✅ **Suggestion** kamu sudah terkirim dan sedang menunggu peninjauan admin!', ephemeral: true });
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_v_plain') {
    const text = interaction.fields.getTextInputValue('v_plain_text').trim();
    await interaction.channel.send(text);
    addLog('PANEL (!v)', `Kirim chat biasa ke #${interaction.channel.name}`);
    return interaction.reply({ content: 'Chat berhasil dikirim!', ephemeral: true });
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_v_dm') {
    const targetInput = interaction.fields.getTextInputValue('v_dm_user').trim();
    const title = interaction.fields.getTextInputValue('v_dm_title').trim();
    const body = interaction.fields.getTextInputValue('v_dm_body').trim();

    let member = interaction.guild.members.cache.get(targetInput);
    if (!member) {
      member = interaction.guild.members.cache.find(
        (m) => m.user.username.toLowerCase() === targetInput.toLowerCase() || m.displayName.toLowerCase() === targetInput.toLowerCase()
      );
    }
    if (!member) {
      return interaction.reply({ content: `Member "${targetInput}" tidak ditemukan.`, ephemeral: true });
    }
    try {
      if (title) {
        const eb = new EmbedBuilder().setTitle(title).setDescription(body).setColor('#5865f2').setTimestamp();
        await member.user.send({ embeds: [eb] });
      } else {
        await member.user.send(body);
      }
      addLog('DM (!v)', `Kirim PM ke ${member.user.tag}`);
      return interaction.reply({ content: `DM berhasil dikirim ke ${member.user.tag}!`, ephemeral: true });
    } catch (err) {
      return interaction.reply({ content: `Gagal kirim DM: ${err.message}`, ephemeral: true });
    }
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_v_send') {
    const title = interaction.fields.getTextInputValue('v_title').trim();
    const content = interaction.fields.getTextInputValue('v_content').trim();
    if (title) {
      const eb = new EmbedBuilder().setTitle(title).setDescription(content).setColor('#5865f2').setTimestamp();
      await interaction.channel.send({ embeds: [eb] });
    } else {
      await interaction.channel.send(content);
    }
    addLog('PANEL (!v)', `Kirim pesan ke #${interaction.channel.name}`);
    return interaction.reply({ content: 'Pesan berhasil dikirim ke channel ini!', ephemeral: true });
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_create_giveaway') {
    const prize = interaction.fields.getTextInputValue('gw_prize');
    const count = Math.max(1, Number(interaction.fields.getTextInputValue('gw_winners')) || 1);
    const months = Number(interaction.fields.getTextInputValue('gw_months')) || 0;
    const days = Number(interaction.fields.getTextInputValue('gw_days')) || 0;
    const mins = Number(interaction.fields.getTextInputValue('gw_duration')) || 0;
    const totalMins = Math.max(1, months * 30 * 24 * 60 + days * 24 * 60 + mins);
    const startedAt = Date.now();
    const endsAt = startedAt + totalMins * 60 * 1000;

    const embed = new EmbedBuilder()
      .setTitle(`🎉 GIVEAWAY: ${prize}`)
      .setDescription(
        `Hadiah: **${prize}**\nPemenang: **${count}**\nPeserta: **0**\nBerakhir: <t:${Math.floor(endsAt / 1000)}:R>`
      )
      .setColor('#a371f7')
      .setTimestamp();

    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId('btn_join_giveaway')
        .setLabel('Ikut Giveaway 🎉')
        .setStyle(ButtonStyle.Primary)
    );

    const msg = await interaction.channel.send({ embeds: [embed], components: [row] });
    if (!botConfig.giveaways) botConfig.giveaways = [];
    botConfig.giveaways.push({
      id: msg.id,
      channelId: interaction.channel.id,
      messageId: msg.id,
      prize,
      winnerCount: count,
      startedAt,
      endsAt,
      participants: [],
      winners: [],
      ended: false,
    });
    saveConfig(botConfig);
    addLog('GIVEAWAY', `Mulai "${prize}" via !d (${count} pemenang, ${totalMins} menit)`);
    return interaction.reply({ content: `Giveaway **${prize}** berhasil dibuat di channel ini!`, ephemeral: true });
  }

  if (interaction.isModalSubmit() && interaction.customId === 'modal_create_ticket') {
    const guild = interaction.guild;
    const safeName = interaction.user.username.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16) || 'user';
    const channelName = `ticket-${safeName}`;

    const keperluan = interaction.fields.getTextInputValue('ticket_keperluan');
    const nick = interaction.fields.getTextInputValue('ticket_nick');
    const keluhan = interaction.fields.getTextInputValue('ticket_keluhan');
    const tambahan = interaction.fields.getTextInputValue('ticket_tambahan') || '-';

    try {
      const overwrites = [
        {
          id: guild.roles.everyone.id,
          deny: [PermissionFlagsBits.ViewChannel],
        },
        {
          id: interaction.user.id,
          allow: [
            PermissionFlagsBits.ViewChannel,
            PermissionFlagsBits.SendMessages,
            PermissionFlagsBits.ReadMessageHistory,
          ],
        },
        {
          id: client.user.id,
          allow: [
            PermissionFlagsBits.ViewChannel,
            PermissionFlagsBits.SendMessages,
            PermissionFlagsBits.ManageChannels,
          ],
        },
      ];

      if (botConfig.ticketAdminRoleId) {
        overwrites.push({
          id: botConfig.ticketAdminRoleId,
          allow: [
            PermissionFlagsBits.ViewChannel,
            PermissionFlagsBits.SendMessages,
            PermissionFlagsBits.ReadMessageHistory,
          ],
        });
      }

      const ticketChannel = await guild.channels.create({
        name: channelName,
        type: ChannelType.GuildText,
        permissionOverwrites: overwrites,
      });

      const embed = new EmbedBuilder()
        .setTitle('Ticket Baru Dibuat')
        .setDescription(`Halo ${interaction.user}, staff akan segera memeriksa laporan kamu.`)
        .addFields(
          { name: 'Keperluan', value: keperluan, inline: true },
          { name: 'Nickname Roblox', value: nick, inline: true },
          { name: 'Keluhan / Detail', value: keluhan, inline: false },
          { name: 'Kronologi / Info Tambahan', value: tambahan, inline: false }
        )
        .setColor('#5865f2')
        .setTimestamp();

      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder()
          .setCustomId('btn_claim_ticket')
          .setLabel('Claim Ticket')
          .setStyle(ButtonStyle.Success),
        new ButtonBuilder()
          .setCustomId('btn_close_ticket')
          .setLabel('Tutup Ticket')
          .setStyle(ButtonStyle.Danger)
      );

      await ticketChannel.send({ embeds: [embed], components: [row] });
      addLog('TICKET', `${interaction.user.tag} (${nick}) membuat #${channelName}`);
      return interaction.reply({
        content: `Ticket kamu sudah dibuat: ${ticketChannel}`,
        ephemeral: true,
      });
    } catch (err) {
      return interaction.reply({ content: `Gagal membuat ticket: ${err.message}`, ephemeral: true });
    }
  }
});

// API: Status, daftar channel, role, & member untuk panel
app.get('/api/status', requireAdmin, (req, res) => {
  if (!client.isReady()) {
    return res.json({ ready: false, tag: null, channels: [], roles: [], members: [], logs: recentLogs });
  }

  const channels = [];
  const voiceChannels = [];
  const roles = [];
  const members = [];
  let totalMemberCount = 0;
  client.guilds.cache.forEach((guild) => {
    totalMemberCount = guild.memberCount;
    guild.channels.cache.forEach((ch) => {
      if (ch.isTextBased() && !ch.isThread()) {
        channels.push({
          id: ch.id,
          name: `${guild.name} / #${ch.name}`,
        });
      }
      if (ch.type === ChannelType.GuildVoice) {
        voiceChannels.push({
          id: ch.id,
          name: `${guild.name} / 🔊 ${ch.name}`,
        });
      }
    });
    guild.roles.cache.forEach((role) => {
      if (role.name !== '@everyone' && !role.managed) {
        roles.push({
          id: role.id,
          name: `${guild.name} / @${role.name}`,
          rawName: role.name,
          position: role.position,
        });
      }
    });
    guild.members.cache.forEach((member) => {
      if (!member.user.bot) {
        const mRoles = member.roles.cache
          .filter((r) => r.name !== '@everyone' && !r.managed)
          .sort((a, b) => b.position - a.position)
          .map((r) => ({ id: r.id, name: r.name }));
        members.push({
          id: member.id,
          name: member.displayName || member.user.username,
          tag: member.user.username,
          roles: mRoles,
        });
      }
    });
  });

  roles.sort((a, b) => b.position - a.position);

  const giveawaysWithParticipants = (botConfig.giveaways || []).map((gw) => ({
    ...gw,
    participantsList: (gw.participants || []).map((uid) => {
      const m = members.find((x) => x.id === uid);
      const u = client.users.cache.get(uid);
      return {
        id: uid,
        name: m ? m.name : u ? u.username : uid,
        tag: m ? m.tag : u ? u.username : uid,
      };
    }),
  }));

  const cookie = req.headers.cookie || '';
  const match = cookie.match(/admin_auth=([^;]+)/);
  const sid = match ? decodeURIComponent(match[1]) : null;
  const currentUser = sid && botConfig.oauthSessions ? botConfig.oauthSessions[sid] || null : null;

  res.json({
    ready: true,
    tag: client.user.tag,
    currentUser,
    channels,
    voiceChannels,
    totalMemberCount,
    memberCounter: botConfig.memberCounter || {},
    roles,
    members,
    ticketAdminRoleId: botConfig.ticketAdminRoleId,
    viewCmd: botConfig.viewCmd || '!v',
    viewAllowedRoleIds: botConfig.viewAllowedRoleIds || [],
    giveaways: giveawaysWithParticipants,
    giveawaySettings: botConfig.giveawaySettings,
    dmInbox,
    submissions: botConfig.submissions || [],
    tradingItems: botConfig.tradingItems || [],
    tradingPosts: botConfig.tradingPosts || [],
    logs: recentLogs,
  });
});

// Helper bangun payload pesan (teks, embed, media, tombol)
function buildMessagePayload({ content, embed, buttons }) {
  const hasEmbed =
    embed &&
    (embed.title ||
      embed.description ||
      embed.imageUrl ||
      embed.imageData ||
      embed.thumbnailUrl ||
      embed.footer ||
      embed.authorName ||
      (Array.isArray(embed.fields) && embed.fields.length > 0));

  const payload = {};
  if (content) payload.content = content;

  if (hasEmbed) {
    const eb = new EmbedBuilder();
    if (embed.authorName) {
      eb.setAuthor({
        name: embed.authorName,
        iconURL: embed.authorIconUrl || undefined,
      });
    }
    if (embed.title) eb.setTitle(embed.title);
    if (embed.url) eb.setURL(embed.url);
    if (embed.description) eb.setDescription(embed.description);
    if (embed.color) eb.setColor(embed.color);
    if (embed.thumbnailData && embed.thumbnailData.startsWith('data:image/')) {
      const isGif = embed.thumbnailData.startsWith('data:image/gif');
      const fname = isGif ? 'thumb.gif' : 'thumb.png';
      const buf = Buffer.from(embed.thumbnailData.split(',')[1], 'base64');
      payload.files = payload.files || [];
      payload.files.push(new AttachmentBuilder(buf, { name: fname }));
      eb.setThumbnail(`attachment://${fname}`);
    } else if (embed.thumbnailData && embed.thumbnailData.startsWith('data:video/')) {
      const buf = Buffer.from(embed.thumbnailData.split(',')[1], 'base64');
      payload.files = payload.files || [];
      payload.files.push(new AttachmentBuilder(buf, { name: 'thumb_video.mp4' }));
    } else if (embed.thumbnailUrl) {
      eb.setThumbnail(embed.thumbnailUrl);
    }

    if (embed.imageData && embed.imageData.startsWith('data:image/')) {
      const isGif = embed.imageData.startsWith('data:image/gif');
      const fname = isGif ? 'banner.gif' : 'banner.png';
      const buf = Buffer.from(embed.imageData.split(',')[1], 'base64');
      payload.files = payload.files || [];
      payload.files.push(new AttachmentBuilder(buf, { name: fname }));
      eb.setImage(`attachment://${fname}`);
    } else if (embed.imageData && embed.imageData.startsWith('data:video/')) {
      const buf = Buffer.from(embed.imageData.split(',')[1], 'base64');
      payload.files = payload.files || [];
      payload.files.push(new AttachmentBuilder(buf, { name: 'video.mp4' }));
    } else if (embed.imageUrl) {
      eb.setImage(embed.imageUrl);
    }
    if (Array.isArray(embed.fields) && embed.fields.length > 0) {
      const validFields = embed.fields
        .filter((f) => f.name && f.value)
        .slice(0, 25)
        .map((f) => ({ name: f.name, value: f.value, inline: Boolean(f.inline) }));
      if (validFields.length) eb.addFields(validFields);
    }
    if (embed.footer) {
      eb.setFooter({
        text: embed.footer,
        iconURL: embed.footerIconUrl || undefined,
      });
    }
    if (embed.timestamp !== false) eb.setTimestamp();
    payload.embeds = [eb];
  }

  if (Array.isArray(buttons) && buttons.length > 0) {
    const validBtns = buttons
      .filter((b) => b.label && b.url && /^https?:\/\//i.test(b.url))
      .slice(0, 5);
    if (validBtns.length > 0) {
      const row = new ActionRowBuilder().addComponents(
        validBtns.map((b) =>
          new ButtonBuilder()
            .setLabel(b.label.slice(0, 80))
            .setURL(b.url)
            .setStyle(ButtonStyle.Link)
        )
      );
      payload.components = [row];
    }
  }

  return payload;
}

// API: Ambil 20 pesan terakhir di channel untuk fitur Reply
app.get('/api/messages', async (req, res) => {
  const { channelId } = req.query;
  if (!channelId) return res.status(400).json({ error: 'channelId wajib diisi' });
  try {
    const channel = await client.channels.fetch(channelId);
    if (!channel || !channel.isTextBased()) {
      return res.status(404).json({ error: 'Channel tidak ditemukan' });
    }
    const msgs = await channel.messages.fetch({ limit: 20 });
    const list = Array.from(msgs.values()).map((m) => ({
      id: m.id,
      author: m.author.tag,
      isBot: m.author.bot,
      preview: (m.content || (m.embeds[0] && m.embeds[0].title) || '[Embed/Lampiran]').slice(0, 60),
    }));
    res.json({ messages: list });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Kirim pesan (teks &/atau embed) dari panel ke channel Discord
app.post('/api/send', async (req, res) => {
  const { channelId, content, embed, buttons, replyToMessageId } = req.body;
  if (!channelId || (!content && !embed)) {
    return res.status(400).json({ error: 'channelId dan minimal content atau embed wajib diisi' });
  }

  try {
    const channel = await client.channels.fetch(channelId);
    if (!channel || !channel.isTextBased()) {
      return res.status(404).json({ error: 'Channel tidak ditemukan' });
    }

    const payload = buildMessagePayload({ content, embed, buttons });
    if (replyToMessageId) {
      payload.reply = { messageReference: replyToMessageId, failIfNotExists: false };
    }
    if (embed && embed.mediaPosition === 'below' && payload.files && payload.embeds) {
      const files = payload.files;
      delete payload.files;
      await channel.send(payload);
      await channel.send({ files });
    } else {
      await channel.send(payload);
    }
    addLog('PANEL', `Kirim ke #${channel.name}: ${embed?.title || content || 'Embed'}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Kirim DM (PM) ke member tertentu (teks biasa &/atau embed)
app.post('/api/dm', async (req, res) => {
  const { userId, content, embed, buttons } = req.body;
  if (!userId || (!content && !embed)) {
    return res.status(400).json({ error: 'userId dan minimal content atau embed wajib diisi' });
  }

  try {
    const user = await client.users.fetch(userId);
    if (!user) return res.status(404).json({ error: 'User tidak ditemukan' });

    const payload = buildMessagePayload({ content, embed, buttons });
    await user.send(payload);
    dmInbox.forEach((m) => {
      if (m.userId === userId) m.replied = true;
    });
    addLog('DM', `Kirim PM ke ${user.tag}: ${embed?.title || content || 'Embed'}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: `Gagal kirim DM (mungkin DM user dikunci): ${err.message}` });
  }
});

// API: Update status Report / Suggestion dan kirim DM ke pelapor/pengirim
app.post('/api/submission/status', async (req, res) => {
  const { id, status, note } = req.body;
  const list = botConfig.submissions || [];
  const sub = list.find((s) => s.id === id);
  if (!sub) return res.status(404).json({ error: 'Data tidak ditemukan.' });
  if (sub.status === 'approved' || sub.status === 'rejected') {
    return res.status(400).json({ error: 'Status sudah final dan tidak bisa diubah lagi.' });
  }

  sub.status = status || 'review';
  sub.note = (note || '').trim();
  saveConfig(botConfig);

  const labelMap = {
    review: { text: '🔍 Sedang Ditinjau', color: '#d29922' },
    approved: { text: '✅ Disetujui', color: '#3fb950' },
    rejected: { text: '❌ Ditolak', color: '#f85149' },
  };
  const info = labelMap[sub.status] || labelMap.review;
  const typeLabel = sub.type === 'report' ? 'Report Player' : 'Suggestion Game';

  try {
    const user = await client.users.fetch(sub.userId);
    if (user) {
      const eb = new EmbedBuilder()
        .setTitle(`Update Status ${typeLabel}`)
        .setColor(info.color)
        .addFields(
          { name: 'Status', value: info.text, inline: true },
          { name: 'Nick Roblox', value: sub.robloxNick || '-', inline: true },
          { name: 'Isi Laporan / Saran', value: sub.detail.slice(0, 1000), inline: false }
        )
        .setTimestamp();
      if (sub.note) {
        eb.addFields({ name: 'Catatan Admin', value: sub.note, inline: false });
      }
      await user.send({ embeds: [eb] });
    }
  } catch (_) {}

  addLog('SUBMISSION', `${typeLabel} (${sub.userTag}) -> ${info.text}`);
  res.json({ ok: true });
});

// API: Hapus Report / Suggestion
app.post('/api/submission/delete', (req, res) => {
  const { id, all } = req.body;
  if (all) {
    botConfig.submissions = [];
    saveConfig(botConfig);
    return res.json({ ok: true });
  }
  botConfig.submissions = (botConfig.submissions || []).filter((s) => s.id !== id);
  saveConfig(botConfig);
  res.json({ ok: true });
});

// Roblox Inventory & Live Trade Rooms
const robloxInventories = {}; // nickLower -> [{ name, amount }]
const tradeRooms = {}; // roomId -> { id, postId, itemName, sellerNick, buyerNick, sellerAccepted, buyerAccepted, completed, messages: [] }
const completedTradesQueue = [];

// API: Roblox kirim inventory player
app.post('/api/roblox/inventory', (req, res) => {
  const auth = req.headers['x-api-key'];
  if (auth !== ROBLOX_API_KEY) return res.status(401).json({ error: 'Unauthorized' });
  const { nick, items } = req.body;
  if (!nick) return res.status(400).json({ error: 'nick wajib diisi' });
  robloxInventories[nick.toLowerCase()] = Array.isArray(items) ? items : [];
  res.json({ ok: true });
});

// API: Web ambil inventory player berdasarkan nick Roblox
app.get('/api/roblox/inventory', (req, res) => {
  const nick = (req.query.nick || '').toLowerCase();
  res.json({ items: robloxInventories[nick] || [] });
});

// API: Roblox polling trade yang sudah disetujui kedua belah pihak
app.get('/api/roblox/trades', (req, res) => {
  const auth = req.headers['x-api-key'];
  if (auth !== ROBLOX_API_KEY) return res.status(401).json({ error: 'Unauthorized' });
  const trades = completedTradesQueue.splice(0, completedTradesQueue.length);
  res.json({ trades });
});

// API: Mulai / Buka Trade Room dari postingan
app.post('/api/trade/offer', (req, res) => {
  const { postId, buyerNick } = req.body;
  const post = (botConfig.tradingPosts || []).find((p) => p.id === postId);
  if (!post) return res.status(404).json({ error: 'Postingan tidak ditemukan.' });
  if (!buyerNick) return res.status(400).json({ error: 'Nickname Roblox kamu wajib diisi.' });

  const roomId = `${postId}_${buyerNick.toLowerCase()}`;
  if (!tradeRooms[roomId]) {
    tradeRooms[roomId] = {
      id: roomId,
      postId,
      itemName: post.itemName,
      offer: post.offer,
      sellerNick: post.robloxNick,
      buyerNick,
      sellerAccepted: false,
      buyerAccepted: false,
      completed: false,
      messages: [
        {
          sender: 'SYSTEM',
          text: `Ruang trade dibuka antara ${post.robloxNick} dan ${buyerNick} untuk item ${post.itemName}.`,
          time: new Date().toLocaleTimeString('id-ID', { hour12: false }),
        },
      ],
    };
  }
  res.json({ ok: true, room: tradeRooms[roomId] });
});

// API: Ambil state Trade Room
app.get('/api/trade/room', (req, res) => {
  const room = tradeRooms[req.query.roomId];
  if (!room) return res.status(404).json({ error: 'Room tidak ditemukan.' });
  res.json({
    room,
    sellerInventory: robloxInventories[room.sellerNick.toLowerCase()] || [],
    buyerInventory: robloxInventories[room.buyerNick.toLowerCase()] || [],
  });
});

// API: Kirim chat di Trade Room
app.post('/api/trade/chat', (req, res) => {
  const { roomId, senderNick, message } = req.body;
  const room = tradeRooms[roomId];
  if (!room || !message) return res.status(400).json({ error: 'Data tidak valid.' });
  room.messages.push({
    sender: senderNick || 'User',
    text: message.trim().slice(0, 300),
    time: new Date().toLocaleTimeString('id-ID', { hour12: false }),
  });
  if (room.messages.length > 100) room.messages.shift();
  res.json({ ok: true });
});

// API: Setujui Trade (Seller / Buyer)
app.post('/api/trade/accept', (req, res) => {
  const { roomId, role } = req.body;
  const room = tradeRooms[roomId];
  if (!room) return res.status(404).json({ error: 'Room tidak ditemukan.' });
  if (role === 'seller') room.sellerAccepted = true;
  if (role === 'buyer') room.buyerAccepted = true;

  if (room.sellerAccepted && room.buyerAccepted && !room.completed) {
    room.completed = true;
    room.messages.push({
      sender: 'SYSTEM',
      text: '✅ Kedua pihak setuju! Trade diproses ke server Roblox.',
      time: new Date().toLocaleTimeString('id-ID', { hour12: false }),
    });
    completedTradesQueue.push({
      roomId: room.id,
      itemName: room.itemName,
      sellerNick: room.sellerNick,
      buyerNick: room.buyerNick,
      time: Date.now(),
    });
    addLog('TRADING', `Trade selesai: ${room.sellerNick} <-> ${room.buyerNick} (${room.itemName})`);
  }
  res.json({ ok: true, room });
});

function getTradeUser(req) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/trade_auth=([^;]+)/);
  if (!match) return null;
  const sid = decodeURIComponent(match[1]);
  const sessions = botConfig.tradeSessions || {};
  const s = sessions[sid];
  if (!s || Date.now() >= s.expiresAt) {
    if (s) {
      delete sessions[sid];
      saveConfig(botConfig);
    }
    return null;
  }
  return s;
}

// API: Ambil daftar postingan trading untuk web publik (wajib login Discord)
app.get('/api/trading/posts', (req, res) => {
  const tradeUser = getTradeUser(req);
  if (!tradeUser) return res.status(401).json({ error: 'Login Discord diperlukan' });
  res.json({
    currentUser: tradeUser,
    items: botConfig.tradingItems || [],
    posts: botConfig.tradingPosts || [],
  });
});

// API: Buat postingan trading langsung dari web /trading
app.post('/api/trading/posts', (req, res) => {
  const tradeUser = getTradeUser(req);
  if (!tradeUser) return res.status(401).json({ error: 'Login Discord diperlukan' });
  const { itemName, offer, robloxNick, note } = req.body;
  if (!itemName || !offer || !robloxNick) {
    return res.status(400).json({ error: 'Item, Penawaran, dan Nickname Roblox wajib diisi.' });
  }
  if (!botConfig.tradingPosts) botConfig.tradingPosts = [];
  const post = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    itemName: itemName.trim().slice(0, 80),
    offer: offer.trim().slice(0, 300),
    robloxNick: robloxNick.trim().slice(0, 50),
    discordTag: tradeUser.userTag,
    userId: tradeUser.userId,
    note: (note || '-').trim().slice(0, 200),
    createdAt: Date.now(),
  };
  botConfig.tradingPosts.unshift(post);
  if (botConfig.tradingPosts.length > 200) botConfig.tradingPosts.pop();
  saveConfig(botConfig);
  addLog('TRADING (WEB)', `${post.robloxNick} (${tradeUser.userTag}) posting trade ${post.itemName}`);
  res.json({ ok: true, post });
});

// API: Edit postingan trading (khusus pembuatnya)
app.post('/api/trading/posts/edit', (req, res) => {
  const tradeUser = getTradeUser(req);
  if (!tradeUser) return res.status(401).json({ error: 'Login Discord diperlukan' });
  const { id, itemName, offer, robloxNick, note } = req.body;
  const post = (botConfig.tradingPosts || []).find((p) => p.id === id);
  if (!post) return res.status(404).json({ error: 'Postingan tidak ditemukan.' });
  if (post.userId !== tradeUser.userId) {
    return res.status(403).json({ error: 'Hanya pembuat postingan yang bisa mengedit.' });
  }
  if (itemName) post.itemName = itemName.trim().slice(0, 80);
  if (offer) post.offer = offer.trim().slice(0, 300);
  if (robloxNick) post.robloxNick = robloxNick.trim().slice(0, 50);
  post.note = (note || '-').trim().slice(0, 200);
  saveConfig(botConfig);
  res.json({ ok: true, post });
});

// API: Hapus postingan trading (pembuatnya atau admin)
app.post('/api/trading/posts/delete', (req, res) => {
  const isAdmin = isAdminAuthed(req);
  const tradeUser = getTradeUser(req);
  if (!isAdmin && !tradeUser) return res.status(401).json({ error: 'Unauthorized' });

  const { id } = req.body;
  const post = (botConfig.tradingPosts || []).find((p) => p.id === id);
  if (!post) return res.status(404).json({ error: 'Postingan tidak ditemukan.' });
  if (!isAdmin && post.userId !== tradeUser.userId) {
    return res.status(403).json({ error: 'Hanya pembuat postingan atau admin yang bisa menghapus.' });
  }
  botConfig.tradingPosts = (botConfig.tradingPosts || []).filter((p) => p.id !== id);
  saveConfig(botConfig);
  res.json({ ok: true });
});

// API: Tambah / Hapus item trading (dengan nama & foto)
app.post('/api/trading/items', requireAdmin, (req, res) => {
  const { action, name, imageUrl } = req.body;
  if (!botConfig.tradingItems) botConfig.tradingItems = [];
  if (action === 'delete') {
    botConfig.tradingItems = botConfig.tradingItems.filter((x) => (typeof x === 'string' ? x : x.name) !== name);
  } else if (name && name.trim()) {
    const clean = name.trim().slice(0, 80);
    const exists = botConfig.tradingItems.some((x) => (typeof x === 'string' ? x : x.name) === clean);
    if (!exists) {
      botConfig.tradingItems.push({ name: clean, imageUrl: (imageUrl || '').trim() });
    }
  }
  saveConfig(botConfig);
  res.json({ ok: true, tradingItems: botConfig.tradingItems });
});

// API: Kirim Panel Trading ke channel Discord
app.post('/api/panel/trading', async (req, res) => {
  const { channelId, title, description } = req.body;
  if (!channelId) return res.status(400).json({ error: 'channelId wajib diisi' });
  try {
    const channel = await client.channels.fetch(channelId);
    if (!channel || !channel.isTextBased()) {
      return res.status(404).json({ error: 'Channel tidak ditemukan' });
    }
    const embed = new EmbedBuilder()
      .setTitle(title || '🛒 Panel Trading')
      .setDescription(description || 'Klik tombol di bawah ini untuk memilih item dan membuat postingan trading.')
      .setColor('#3fb950');
    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder().setCustomId('btn_open_trading').setLabel('Buat Postingan Trading').setStyle(ButtonStyle.Success),
      new ButtonBuilder().setLabel('🌐 Buka Web Trading').setStyle(ButtonStyle.Link).setURL(`${PUBLIC_URL}/trading`)
    );
    await channel.send({ embeds: [embed], components: [row] });
    addLog('PANEL', `Kirim Panel Trading ke #${channel.name}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Berikan atau hapus role member dari panel
app.post('/api/role/assign', async (req, res) => {
  const { userId, roleId, action } = req.body;
  if (!userId || !roleId) {
    return res.status(400).json({ error: 'userId dan roleId wajib diisi' });
  }
  try {
    let targetMember = null;
    for (const guild of client.guilds.cache.values()) {
      const m = await guild.members.fetch(userId).catch(() => null);
      if (m && guild.roles.cache.has(roleId)) {
        targetMember = m;
        break;
      }
    }
    if (!targetMember) {
      return res.status(404).json({ error: 'Member atau Role tidak ditemukan di server yang sama.' });
    }
    if (action === 'remove') {
      await targetMember.roles.remove(roleId);
      addLog('ROLE', `Hapus role ${roleId} dari ${targetMember.user.tag}`);
    } else {
      await targetMember.roles.add(roleId);
      addLog('ROLE', `Berikan role ${roleId} ke ${targetMember.user.tag}`);
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: `Gagal ubah role (pastikan posisi role bot lebih tinggi): ${err.message}` });
  }
});

// API: Simpan pengaturan Member Counter & Target Voice Channel
app.post('/api/member-counter/settings', requireAdmin, async (req, res) => {
  const { enabled, memberChannelId, targetChannelId, targetCount, memberFormat, targetFormat } = req.body;
  botConfig.memberCounter = {
    enabled: Boolean(enabled),
    memberChannelId: memberChannelId || null,
    targetChannelId: targetChannelId || null,
    targetCount: Math.max(1, Number(targetCount) || 100),
    memberFormat: (memberFormat || 'Members: {count}').trim(),
    targetFormat: (targetFormat || 'Target: {target}').trim(),
  };
  saveConfig(botConfig);
  for (const guild of client.guilds.cache.values()) {
    await updateMemberCounterChannels(guild);
  }
  addLog('COUNTER', `Update Member Counter (Target: ${botConfig.memberCounter.targetCount})`);
  res.json({ ok: true, memberCounter: botConfig.memberCounter });
});

// API: Buat otomatis 2 Voice Channel terkunci untuk Member & Target
app.post('/api/member-counter/create-channels', requireAdmin, async (req, res) => {
  try {
    const guild = client.guilds.cache.first();
    if (!guild) return res.status(404).json({ error: 'Server tidak ditemukan.' });

    const mc = botConfig.memberCounter || { targetCount: 100, memberFormat: 'Members: {count}', targetFormat: 'Target: {target}' };
    const count = guild.memberCount;
    const target = Number(mc.targetCount) || 100;

    const lockedPerms = [
      {
        id: guild.roles.everyone.id,
        deny: [PermissionFlagsBits.Connect],
        allow: [PermissionFlagsBits.ViewChannel],
      },
      {
        id: client.user.id,
        allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.ManageChannels, PermissionFlagsBits.Connect],
      },
    ];

    const memberVc = await guild.channels.create({
      name: (mc.memberFormat || 'Members: {count}').replace(/\{count\}/g, count).replace(/\{target\}/g, target),
      type: ChannelType.GuildVoice,
      permissionOverwrites: lockedPerms,
    });

    const targetVc = await guild.channels.create({
      name: (mc.targetFormat || 'Target: {target}').replace(/\{count\}/g, count).replace(/\{target\}/g, target),
      type: ChannelType.GuildVoice,
      permissionOverwrites: lockedPerms,
    });

    botConfig.memberCounter = {
      ...mc,
      enabled: true,
      memberChannelId: memberVc.id,
      targetChannelId: targetVc.id,
    };
    saveConfig(botConfig);
    addLog('COUNTER', 'Membuat 2 Voice Channel Member & Target terkunci');
    res.json({ ok: true, memberCounter: botConfig.memberCounter });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Kirim Panel Pilih Bahasa (Auto-Translate) ke channel & simpan setting welcome
app.post('/api/translate/panel', requireAdmin, async (req, res) => {
  const { channelId, welcomeEnabled } = req.body;
  botConfig.translateSettings = {
    welcomeEnabled: Boolean(welcomeEnabled),
    panelChannelId: channelId || null,
  };
  saveConfig(botConfig);

  if (channelId) {
    try {
      const ch = await client.channels.fetch(channelId);
      if (ch && ch.isTextBased()) {
        await ch.send(buildLanguageMenuPayload());
        addLog('TRANSLATE', `Kirim Panel Bahasa ke #${ch.name}`);
      }
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  }
  res.json({ ok: true });
});

// API: Hapus DM dari Inbox (satu atau semua)
app.post('/api/dm/delete', (req, res) => {
  const { id, all } = req.body;
  if (all) {
    dmInbox.length = 0;
    return res.json({ ok: true });
  }
  if (id) {
    const idx = dmInbox.findIndex((m) => m.id === id);
    if (idx !== -1) dmInbox.splice(idx, 1);
  }
  res.json({ ok: true });
});

// API: Simpan command & role yang diizinkan menggunakan command view panel
app.post('/api/panel/view-roles', async (req, res) => {
  const { viewCmd, allowedRoleIds } = req.body;
  botConfig.viewCmd = (viewCmd || '/1').trim();
  botConfig.viewAllowedRoleIds = Array.isArray(allowedRoleIds) ? allowedRoleIds : [];
  saveConfig(botConfig);
  await syncSlashCommands();
  addLog('PANEL', `Update command ${botConfig.viewCmd} (${botConfig.viewAllowedRoleIds.length} role)`);
  res.json({ ok: true });
});

// API: Kirim Panel Ticket ke channel & simpan role admin ticket
app.post('/api/panel/ticket', async (req, res) => {
  const { channelId, adminRoleId, title, description } = req.body;
  if (!channelId) return res.status(400).json({ error: 'channelId wajib diisi' });

  try {
    const channel = await client.channels.fetch(channelId);
    if (!channel || !channel.isTextBased()) {
      return res.status(404).json({ error: 'Channel tidak ditemukan' });
    }

    if (adminRoleId) {
      botConfig.ticketAdminRoleId = adminRoleId;
      saveConfig(botConfig);
    }

    const embed = new EmbedBuilder()
      .setTitle(title || 'Pusat Bantuan / Ticket')
      .setDescription(description || 'Klik tombol di bawah ini untuk membuat ticket baru dengan staff.')
      .setColor('#5865f2');

    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId('btn_create_ticket')
        .setLabel('Buat Ticket')
        .setStyle(ButtonStyle.Primary)
    );

    await channel.send({ embeds: [embed], components: [row] });
    addLog('PANEL', `Kirim Panel Ticket ke #${channel.name}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Helper Giveaway: Roll & Reroll
async function finishGiveaway(giveawayId, auto = false) {
  const list = botConfig.giveaways || [];
  const gw = giveawayId ? list.find((g) => g.id === giveawayId) : list[list.length - 1];
  if (!gw) return { ok: false, error: 'Tidak ada giveaway.' };
  if (gw.ended && auto) return { ok: false, error: 'Sudah berakhir.' };

  gw.ended = true;
  const pool = [...gw.participants];
  const winners = [];
  for (let i = 0; i < gw.winnerCount && pool.length > 0; i++) {
    const idx = Math.floor(Math.random() * pool.length);
    winners.push(pool.splice(idx, 1)[0]);
  }
  gw.winners = winners;
  saveConfig(botConfig);

  try {
    const ch = await client.channels.fetch(gw.channelId);
    const winnerText = winners.length ? winners.map((id) => `<@${id}>`).join(', ') : 'Tidak ada peserta';
    const msg = await ch.messages.fetch(gw.messageId).catch(() => null);
    if (msg) {
      const endedEmbed = EmbedBuilder.from(msg.embeds[0])
        .setColor('#3fb950')
        .setDescription(
          `Hadiah: **${gw.prize}**\nPemenang: ${winnerText}\nTotal Peserta: **${gw.participants.length}**\nStatus: **Selesai**`
        );
      await msg.edit({ embeds: [endedEmbed], components: [] });
    }
    await ch.send(`🎉 **Giveaway Selesai!**\nHadiah: **${gw.prize}**\nSelamat kepada pemenang: ${winnerText}!`);
  } catch (err) {
    return { ok: false, error: err.message };
  }
  addLog('GIVEAWAY', `Selesai "${gw.prize}" | Pemenang: ${winners.length}`);
  setTimeout(async () => {
    try {
      const ch = await client.channels.fetch(gw.channelId);
      const msg = await ch.messages.fetch(gw.messageId).catch(() => null);
      if (msg) await msg.delete().catch(() => {});
    } catch (_) {}
    botConfig.giveaways = (botConfig.giveaways || []).filter((g) => g.id !== gw.id);
    saveConfig(botConfig);
  }, 2000);
  return { ok: true, winners };
}

async function rerollGiveaway(giveawayId) {
  const list = botConfig.giveaways || [];
  const gw = giveawayId ? list.find((g) => g.id === giveawayId) : list[list.length - 1];
  if (!gw) return { ok: false, error: 'Tidak ada giveaway.' };
  if (!gw.participants.length) return { ok: false, error: 'Belum ada peserta yang masuk.' };

  const newWinner = gw.participants[Math.floor(Math.random() * gw.participants.length)];
  gw.ended = true;
  gw.winners = [newWinner];
  saveConfig(botConfig);

  try {
    const ch = await client.channels.fetch(gw.channelId);
    await ch.send(`🎲 **Reroll Giveaway!**\nHadiah: **${gw.prize}**\nPemenang baru: <@${newWinner}>! Selamat!`);
  } catch (err) {
    return { ok: false, error: err.message };
  }
  addLog('GIVEAWAY', `Reroll "${gw.prize}" -> <@${newWinner}>`);
  return { ok: true, winner: newWinner };
}

setInterval(() => {
  const list = botConfig.giveaways || [];
  list.forEach((gw) => {
    if (!gw.ended && Date.now() >= gw.endsAt) {
      finishGiveaway(gw.id, true);
    }
  });
}, 5000);

// API: Buat Giveaway baru
app.post('/api/giveaway/create', async (req, res) => {
  const { channelId, prize, winnerCount, durationMonths, durationDays, durationMinutes } = req.body;
  if (!channelId || !prize) {
    return res.status(400).json({ error: 'channelId dan prize wajib diisi' });
  }

  try {
    const channel = await client.channels.fetch(channelId);
    if (!channel || !channel.isTextBased()) {
      return res.status(404).json({ error: 'Channel tidak ditemukan' });
    }

    const startedAt = Date.now();
    const totalMins = Math.max(
      1,
      (Number(durationMonths) || 0) * 30 * 24 * 60 +
        (Number(durationDays) || 0) * 24 * 60 +
        (Number(durationMinutes) || 0)
    );
    const endsAt = startedAt + totalMins * 60 * 1000;
    const count = Math.max(1, Number(winnerCount) || 1);

    const embed = new EmbedBuilder()
      .setTitle(`🎉 GIVEAWAY: ${prize}`)
      .setDescription(
        `Hadiah: **${prize}**\nPemenang: **${count}**\nPeserta: **0**\nBerakhir: <t:${Math.floor(endsAt / 1000)}:R>`
      )
      .setColor('#a371f7')
      .setTimestamp();

    const row = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId('btn_join_giveaway')
        .setLabel('Ikut Giveaway 🎉')
        .setStyle(ButtonStyle.Primary)
    );

    const msg = await channel.send({ embeds: [embed], components: [row] });
    const newGw = {
      id: msg.id,
      channelId,
      messageId: msg.id,
      prize,
      winnerCount: count,
      startedAt,
      endsAt,
      participants: [],
      winners: [],
      ended: false,
    };
    if (!botConfig.giveaways) botConfig.giveaways = [];
    botConfig.giveaways.push(newGw);
    saveConfig(botConfig);
    addLog('GIVEAWAY', `Mulai "${prize}" (${count} pemenang, ${totalMins} menit)`);
    res.json({ ok: true, giveaway: newGw });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Edit Giveaway yang sedang berjalan tanpa mengakhirinya
app.post('/api/giveaway/edit', async (req, res) => {
  const { giveawayId, prize, winnerCount, durationMonths, durationDays, durationMinutes } = req.body;
  const list = botConfig.giveaways || [];
  const gw = list.find((g) => g.id === giveawayId);
  if (!gw) return res.status(404).json({ error: 'Giveaway tidak ditemukan.' });

  if (prize && prize.trim()) gw.prize = prize.trim();
  if (winnerCount && Number(winnerCount) >= 1) gw.winnerCount = Number(winnerCount);

  const extraMins =
    (Number(durationMonths) || 0) * 30 * 24 * 60 +
    (Number(durationDays) || 0) * 24 * 60 +
    (Number(durationMinutes) || 0);
  if (extraMins > 0) {
    gw.endsAt = Date.now() + extraMins * 60 * 1000;
  }

  saveConfig(botConfig);

  try {
    const ch = await client.channels.fetch(gw.channelId);
    const msg = await ch.messages.fetch(gw.messageId).catch(() => null);
    if (msg && !gw.ended) {
      const updatedEmbed = EmbedBuilder.from(msg.embeds[0])
        .setTitle(`🎉 GIVEAWAY: ${gw.prize}`)
        .setDescription(
          `Hadiah: **${gw.prize}**\nPemenang: **${gw.winnerCount}**\nPeserta: **${gw.participants.length}**\nBerakhir: <t:${Math.floor(gw.endsAt / 1000)}:R>`
        );
      await msg.edit({ embeds: [updatedEmbed] });
    }
  } catch (_) {}

  addLog('GIVEAWAY', `Edit "${gw.prize}" (${gw.winnerCount} pemenang)`);
  res.json({ ok: true, giveaway: gw });
});

// API: Roll & Reroll Giveaway dari panel
app.post('/api/giveaway/roll', async (req, res) => {
  const result = await finishGiveaway(req.body && req.body.giveawayId, false);
  if (!result.ok) return res.status(400).json(result);
  res.json(result);
});

app.post('/api/giveaway/reroll', async (req, res) => {
  const result = await rerollGiveaway(req.body && req.body.giveawayId);
  if (!result.ok) return res.status(400).json(result);
  res.json(result);
});

// API: Keluarkan paksa peserta dari Giveaway
app.post('/api/giveaway/kick', async (req, res) => {
  const { giveawayId, userId } = req.body;
  const list = botConfig.giveaways || [];
  const gw = giveawayId ? list.find((g) => g.id === giveawayId) : list[list.length - 1];
  if (!gw) return res.status(400).json({ error: 'Tidak ada giveaway.' });
  if (!userId) return res.status(400).json({ error: 'userId wajib diisi.' });

  gw.participants = gw.participants.filter((id) => id !== userId);
  saveConfig(botConfig);

  try {
    const ch = await client.channels.fetch(gw.channelId);
    const msg = await ch.messages.fetch(gw.messageId).catch(() => null);
    if (msg && !gw.ended) {
      const updatedEmbed = EmbedBuilder.from(msg.embeds[0]).setDescription(
        `Hadiah: **${gw.prize}**\nPemenang: **${gw.winnerCount}**\nPeserta: **${gw.participants.length}**\nBerakhir: <t:${Math.floor(gw.endsAt / 1000)}:R>`
      );
      await msg.edit({ embeds: [updatedEmbed] });
    }
  } catch (_) {}

  addLog('GIVEAWAY', `Keluarkan paksa ${userId} dari "${gw.prize}"`);
  res.json({ ok: true });
});

// API: Simpan setting command & role Giveaway
app.post('/api/giveaway/settings', (req, res) => {
  const { rollCmd, rerollCmd, menuCmd, allowedRoleIds } = req.body;
  botConfig.giveawaySettings = {
    rollCmd: (rollCmd || '!roll').trim(),
    rerollCmd: (rerollCmd || '!rel').trim(),
    menuCmd: (menuCmd || '!d').trim(),
    allowedRoleIds: Array.isArray(allowedRoleIds) ? allowedRoleIds : [],
  };
  saveConfig(botConfig);
  addLog('GIVEAWAY', `Update settings (${botConfig.giveawaySettings.rollCmd} / ${botConfig.giveawaySettings.rerollCmd})`);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`Panel berjalan di http://localhost:${PORT}`);
});

client.login(process.env.DISCORD_TOKEN);
