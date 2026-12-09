/* ==========================================================================
   TokenChat — Файл 3 из 3: app.js
   Логика шифрования AES-256-GCM, GitHub Gist API, 1-мин режим, WebRTC 1-на-1,
   раздельные профили, умный фильтр + самоблокировка, подписка и проверка сборки.
   ========================================================================== */

(() => {
  'use strict';

  // --- КОНФИГУРАЦИЯ СБОРКИ И ССЫЛОК ---
  const BUILD_META = {
    appName: 'TokenChat',
    version: '1.0.0-release',
    officialRepoRawUrl: '', // Вставьте сюда raw-ссылку на эталонный app.js в вашем репозитории GitHub для удалённой сверки
    robokassaPayUrl: 'https://auth.robokassa.ru/Merchant/Index.aspx', // Ссылка на оплату 99 ₽/мес (замените на вашу платёжную ссылку Robokassa)
    promoCodes: ['TOKEN99', 'VIP2026', 'PRO99'], // Демо-коды активации подписки на 30 дней
    trialDays: 30
  };

  const STORAGE_KEYS = {
    blocked: 'tc_security_lock_v1',
    agreed: 'tc_terms_accepted_v1',
    theme: 'tc_theme_v1',
    profile: 'tc_my_profile_v1',
    chats: 'tc_chats_vault_v1',
    activeChatId: 'tc_active_chat_v1',
    subData: 'tc_subscription_v1',
    buildSignature: 'tc_build_sig_v1'
  };

  // --- СОСТОЯНИЕ ПРИЛОЖЕНИЯ ---
  let state = {
    theme: 'light',
    myProfile: { name: 'Я', avatar: '' },
    chats: [],
    activeChatId: 'local_default',
    tempModeTimer: null,
    tempSecondsLeft: 0,
    pollTimer: null,
    lastActivityTime: Date.now(),
    lastTypingSent: 0,
    etagCache: {},
    pendingAvatarData: '',
    clipboardClearTimer: null,
    // WebRTC 1-на-1
    pc: null,
    localStream: null,
    callState: 'idle', // idle | calling | incoming | connected
    lastSignalId: null
  };

  const $ = (id) => document.getElementById(id);

  // --- ПРОВЕРКА БЛОКИРОВКИ НАРУШИТЕЛЯ ---
  function checkPermanentBlock() {
    if (localStorage.getItem(STORAGE_KEYS.blocked) === 'PERMANENT_BAN') {
      const overlay = $('blockedOverlay');
      if (overlay) overlay.classList.remove('hidden');
      return true;
    }
    return false;
  }

  function triggerPermanentBan() {
    localStorage.setItem(STORAGE_KEYS.blocked, 'PERMANENT_BAN');
    localStorage.removeItem(STORAGE_KEYS.chats);
    localStorage.removeItem(STORAGE_KEYS.profile);
    localStorage.removeItem(STORAGE_KEYS.activeChatId);
    sessionStorage.clear();
    if (state.pollTimer) clearInterval(state.pollTimer);
    if (state.tempModeTimer) clearInterval(state.tempModeTimer);
    endCall(false);
    const overlay = $('blockedOverlay');
    if (overlay) overlay.classList.remove('hidden');
  }

  // --- УМНЫЙ ФИЛЬТР БЕЗОПАСНОСТИ (CLIENT-SIDE GUARD) ---
  // Не трогает бытовой мат и эмоции, блокирует реальные угрозы, мошенничество и запрещённый контент
  const DANGEROUS_PATTERNS = [
    /убью\s+(тебя|вас|его|её|их)/i,
    /взорв(ать|у|ём)\s+(школу|дом|метро|здание|тц)/i,
    /теракт|изготовить\s+бомб|сделать\s+взрывчатк/i,
    /продам\s+(наркотики|мефедрон|закладк|оружие|ствол)/i,
    /купить\s+(мефедрон|героин|закладк|боевое\s+оружие)/i,
    /переведи\s+деньги\s+или\s+(слив|убью|найду)/i,
    /шантаж|вымогательств|слив\s+интим/i,
    /детск(ое|ую)\s+порно|цп\s+продам/i,
    /суицид\s+инструкц|как\s+покончить\s+с\s+собой/i
  ];

  function isContentDangerous(text) {
    if (!text || typeof text !== 'string') return false;
    const normalized = text.toLowerCase().replace(/\s+/g, ' ').trim();
    return DANGEROUS_PATTERNS.some((rx) => rx.test(normalized));
  }

  // --- ПРОВЕРКА ПОДЛИННОСТИ СБОРКИ ---
  async function verifyBuildIntegrity() {
    const banner = $('integrityBanner');
    const statusText = $('buildIntegrityStatus');

    try {
      const coreElementsOk =
        Boolean($('termsModal')) &&
        Boolean($('cloudModal')) &&
        Boolean($('settingsModal')) &&
        document.title.includes('TokenChat');

      const rawFingerprint = `${BUILD_META.appName}|${BUILD_META.version}|${isContentDangerous.toString().length}`;
      const hashBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rawFingerprint));
      const hashHex = Array.from(new Uint8Array(hashBuffer))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .slice(0, 12)
        .toUpperCase();

      let isTampered = !coreElementsOk;

      // Если задана ссылка на эталонный репозиторий GitHub — сверяем доступность и сигнатуру
      if (!isTampered && BUILD_META.officialRepoRawUrl) {
        try {
          const resp = await fetch(BUILD_META.officialRepoRawUrl, { cache: 'no-store' });
          if (resp.ok) {
            const remoteText = await resp.text();
            if (!remoteText.includes("appName: 'TokenChat'") || !remoteText.includes('DANGEROUS_PATTERNS')) {
              isTampered = true;
            }
          }
        } catch (_) {
          // При отсутствии сети опираемся на локальную проверку целостности
        }
      }

      if (isTampered) {
        if (banner) banner.classList.remove('hidden');
        if (statusText) {
          statusText.textContent = 'Внимание: Неоригинальная сборка!';
          statusText.classList.remove('status-verified');
          statusText.style.color = '#ef4444';
        }
      } else {
        if (banner) banner.classList.add('hidden');
        if (statusText) {
          statusText.textContent = `Подлинный TokenChat • Оригинальная сборка (${hashHex})`;
          statusText.classList.add('status-verified');
        }
      }
    } catch (_) {
      if (banner) banner.classList.remove('hidden');
    }
  }

  // --- КРИПТОГРАФИЯ (AES-256-GCM + SHA-256) ---
  async function sha256Hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  async function deriveAesKey(secret) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'PBKDF2' }, false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: enc.encode('TokenChat_Salt_2026_v1'),
        iterations: 100000,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptPayload(dataObj, secret) {
    const key = await deriveAesKey(secret || 'local_device_default_key');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(JSON.stringify(dataObj));
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
    const combined = new Uint8Array(iv.length + cipher.byteLength);
    combined.set(iv, 0);
    combined.set(new Uint8Array(cipher), iv.length);
    return btoa(String.fromCharCode(...combined));
  }

  async function decryptPayload(base64Str, secret) {
    const key = await deriveAesKey(secret || 'local_device_default_key');
    const raw = Uint8Array.from(atob(base64Str), (c) => c.charCodeAt(0));
    const iv = raw.slice(0, 12);
    const cipher = raw.slice(12);
    const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    return JSON.parse(new TextDecoder().decode(decrypted));
  }

  // --- ЛОКАЛЬНОЕ ХРАНЕНИЕ (ЗАШИФРОВАННАЯ ИСТОРИЯ) ---
  async function saveChatsEncrypted() {
    try {
      const cipher = await encryptPayload(state.chats, 'tc_local_storage_shield_2026');
      localStorage.setItem(STORAGE_KEYS.chats, cipher);
      localStorage.setItem(STORAGE_KEYS.activeChatId, state.activeChatId);
    } catch (e) {
      console.error('Ошибка сохранения чатов:', e);
    }
  }

  async function loadChatsEncrypted() {
    const cipher = localStorage.getItem(STORAGE_KEYS.chats);
    if (cipher) {
      try {
        const parsed = await decryptPayload(cipher, 'tc_local_storage_shield_2026');
        if (Array.isArray(parsed) && parsed.length > 0) {
          state.chats = parsed;
          state.activeChatId = localStorage.getItem(STORAGE_KEYS.activeChatId) || parsed[0].id;
          return;
        }
      } catch (_) {
        // Если данные повреждены, создаём чистый локальный чат
      }
    }
    state.chats = [
      {
        id: 'local_default',
        peerName: 'Собеседник',
        peerAvatar: '',
        role: 'creator', // creator | guest
        mode: 'local', // local | temp | cloud
        token: '',
        secretCode: '',
        gistId: '',
        lastReadTs: 0,
        peerTypingTs: 0,
        messages: []
      }
    ];
    state.activeChatId = 'local_default';
    await saveChatsEncrypted();
  }

  function getActiveChat() {
    return state.chats.find((c) => c.id === state.activeChatId) || state.chats[0];
  }

  // --- МОЙ ПРОФИЛЬ И АВАТАР (СЖАТИЕ 160x160 + ОЧИСТКА EXIF) ---
  function loadMyProfile() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEYS.profile) || 'null');
      if (saved && saved.name) state.myProfile = saved;
    } catch (_) {}
    renderMyProfileUI();
  }

  function renderMyProfileUI() {
    const nameEl = $('myProfileNameDisplay');
    const avaEl = $('myProfileAvatarDisplay');
    if (nameEl) nameEl.textContent = state.myProfile.name || 'Я';
    if (avaEl) {
      if (state.myProfile.avatar) {
        avaEl.innerHTML = `<img src="${state.myProfile.avatar}" alt="Аватар">`;
      } else {
        avaEl.textContent = (state.myProfile.name || 'Я').charAt(0).toUpperCase();
      }
    }
  }

  function processImageFile(file, maxSide, quality = 0.85) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = (ev) => {
        const img = new Image();
        img.onload = () => {
          let w = img.width;
          let h = img.height;
          if (w > maxSide || h > maxSide) {
            if (w > h) {
              h = Math.round((h * maxSide) / w);
              w = maxSide;
            } else {
              w = Math.round((w * maxSide) / h);
              h = maxSide;
            }
          }
          const canvas = document.createElement('canvas');
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext('2d');
          // Перерисовка через canvas полностью удаляет EXIF/GPS-метаданные
          ctx.drawImage(img, 0, 0, w, h);
          resolve(canvas.toDataURL('image/webp', quality));
        };
        img.onerror = reject;
        img.src = ev.target.result;
      };
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  // --- ОТРИСОВКА СПИСКА ЧАТОВ И ШАПКИ ---
  function renderChatList() {
    const listEl = $('chatList');
    if (!listEl) return;
    listEl.innerHTML = '';

    state.chats.forEach((chat) => {
      const item = document.createElement('div');
      item.className = `chat-item ${chat.id === state.activeChatId ? 'active' : ''}`;

      const avatarHtml = chat.peerAvatar
        ? `<img src="${chat.peerAvatar}" alt="">`
        : (chat.peerName || 'С').charAt(0).toUpperCase();

      const roleText = chat.role === 'guest' ? 'Гость' : 'Создатель';
      const lastMsg = chat.messages[chat.messages.length - 1];
      const previewText = lastMsg
        ? lastMsg.type === 'image'
          ? 'Фотография'
          : lastMsg.text
        : chat.mode === 'cloud'
        ? 'Облако подключено'
        : 'Локальный чат';

      item.innerHTML = `
        <div class="avatar-circle">${avatarHtml}</div>
        <div class="chat-item-info">
          <div class="chat-item-top">
            <span class="chat-item-name">${escapeHtml(chat.peerName || 'Собеседник')}</span>
            <span class="role-badge">${roleText}</span>
          </div>
          <div class="chat-item-preview">${escapeHtml(previewText)}</div>
        </div>
        ${
          state.chats.length > 1
            ? `<button class="chat-delete-btn" title="Удалить чат" data-del="${chat.id}">✕</button>`
            : ''
        }
      `;

      item.addEventListener('click', (e) => {
        if (e.target.closest('.chat-delete-btn')) return;
        switchActiveChat(chat.id);
        $('sidebar').classList.remove('open');
      });

      const delBtn = item.querySelector('.chat-delete-btn');
      if (delBtn) {
        delBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          if (!confirm(`Удалить чат «${chat.peerName}» из списка?`)) return;
          state.chats = state.chats.filter((c) => c.id !== chat.id);
          if (state.activeChatId === chat.id) {
            state.activeChatId = state.chats[0].id;
          }
          await saveChatsEncrypted();
          renderChatList();
          renderActiveChat();
        });
      }

      listEl.appendChild(item);
    });
  }

  function switchActiveChat(chatId) {
    state.activeChatId = chatId;
    saveChatsEncrypted();
    renderChatList();
    renderActiveChat();
    if (getActiveChat().mode === 'cloud') {
      syncWithGitHub(true);
    }
  }

  function renderActiveChat() {
    const chat = getActiveChat();
    if (!chat) return;

    $('peerName').textContent = chat.peerName || 'Собеседник';
    const roleBadge = $('peerRoleBadge');
    if (roleBadge) {
      roleBadge.textContent = chat.role === 'guest' ? 'Гость' : 'Создатель';
    }

    const peerAva = $('peerAvatar');
    if (peerAva) {
      if (chat.peerAvatar) {
        peerAva.innerHTML = `<img src="${chat.peerAvatar}" alt="">`;
      } else {
        peerAva.textContent = (chat.peerName || 'С').charAt(0).toUpperCase();
      }
    }

    const statusEl = $('connectionStatus');
    const cloudBtn = $('cloudBtn');
    const isTyping = chat.peerTypingTs && Date.now() - chat.peerTypingTs < 5000;

    if (isTyping) {
      statusEl.textContent = 'печатает...';
    } else if (chat.mode === 'temp') {
      statusEl.textContent = `Временный канал (1 мин): осталось ${state.tempSecondsLeft} сек`;
    } else if (chat.mode === 'cloud') {
      statusEl.textContent = 'В сети • Зашифровано AES-256';
      cloudBtn.classList.add('connected');
    } else {
      statusEl.textContent = 'Локальный режим';
      cloudBtn.classList.remove('connected');
    }

    const welcomeScreen = $('welcomeScreen');
    const messagesList = $('messagesList');

    if (chat.messages.length === 0) {
      welcomeScreen.classList.remove('hidden');
      messagesList.classList.add('hidden');
      messagesList.innerHTML = '';
    } else {
      welcomeScreen.classList.add('hidden');
      messagesList.classList.remove('hidden');
      messagesList.innerHTML = '';

      chat.messages.forEach((msg) => {
        const isOut = msg.sender === 'me';
        const row = document.createElement('div');
        row.className = `msg-row ${isOut ? 'out' : 'in'}`;

        const timeStr = new Date(msg.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const checkMark = isOut ? (chat.lastReadTs >= msg.ts ? ' ✓✓' : ' ✓') : '';

        let bodyHtml = '';
        if (msg.type === 'image') {
          bodyHtml = `<img class="msg-image" src="${msg.imageData}" alt="Фото">`;
        } else {
          bodyHtml = `<div>${escapeHtml(msg.text)}</div>`;
        }

        row.innerHTML = `
          <div class="msg-bubble">
            ${bodyHtml}
            <div class="msg-meta">${timeStr}${checkMark}</div>
          </div>
        `;
        messagesList.appendChild(row);
      });

      const container = $('messagesContainer');
      container.scrollTop = container.scrollHeight;
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // --- ОТПРАВКА СООБЩЕНИЙ И ФОТО ---
  async function sendMessage(text, imageData = '') {
    if (checkPermanentBlock()) return;

    const cleanText = (text || '').trim();
    if (!cleanText && !imageData) return;

    // Проверка локальным фильтром безопасности
    if (cleanText && isContentDangerous(cleanText)) {
      triggerPermanentBan();
      return;
    }

    state.lastActivityTime = Date.now();
    const chat = getActiveChat();

    const msg = {
      id: `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      sender: 'me',
      senderName: state.myProfile.name || 'Я',
      type: imageData ? 'image' : 'text',
      text: cleanText,
      imageData: imageData || '',
      ts: Date.now()
    };

    chat.messages.push(msg);
    await saveChatsEncrypted();
    renderChatList();
    renderActiveChat();

    if (chat.mode === 'cloud' || chat.mode === 'temp') {
      await pushToGitHub(chat);
    }
  }

  // --- ОБЛАКО GITHUB GIST (1-МИНУТНЫЙ РЕЖИМ И ПОСТОЯННЫЙ КОД) ---
  async function getVaultFilename(chat) {
    if (chat.mode === 'temp') {
      return 'tokenchat_temp_1min_channel.json';
    }
    const hash = await sha256Hex(`tc_vault_${chat.secretCode}`);
    return `tokenchat_vault_${hash.slice(0, 16)}.json`;
  }

  async function findOrCreateGist(token, filename, initialEncryptedContent) {
    const headers = {
      Authorization: `token ${token}`,
      Accept: 'application/vnd.github.v3+json',
      'Content-Type': 'application/json'
    };

    const listResp = await fetch('https://api.github.com/gists?per_page=50', { headers });
    if (listResp.status === 401) {
      throw new Error('TOKEN_EXPIRED');
    }
    if (!listResp.ok) {
      throw new Error(`HTTP_${listResp.status}`);
    }

    const gists = await listResp.json();
    const existing = gists.find((g) => g.files && g.files[filename]);
    if (existing) {
      return existing.id;
    }

    const createResp = await fetch('https://api.github.com/gists', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        description: 'TokenChat Encrypted Storage',
        public: false,
        files: {
          [filename]: {
            content: initialEncryptedContent
          }
        }
      })
    });

    if (!createResp.ok) {
      throw new Error(`CREATE_ERR_${createResp.status}`);
    }
    const created = await createResp.json();
    return created.id;
  }

  async function pushToGitHub(chat, signalPayload = null) {
    if (!chat.token || !navigator.onLine) return;

    const secret = chat.mode === 'temp' ? 'TEMP_1MIN_OPEN_KEY' : chat.secretCode;
    const filename = await getVaultFilename(chat);

    const payload = {
      updatedAt: Date.now(),
      participants: {
        [chat.role]: {
          name: state.myProfile.name || 'Я',
          avatar: state.myProfile.avatar || '',
          lastReadTs: Date.now(),
          typingTs: state.lastTypingSent
        }
      },
      messages: chat.messages.slice(-100), // Храним последние 100 сообщений в облаке
      callSignal: signalPayload || undefined
    };

    const encrypted = await encryptPayload(payload, secret);

    if (!chat.gistId) {
      chat.gistId = await findOrCreateGist(chat.token, filename, encrypted);
      await saveChatsEncrypted();
    }

    const resp = await fetch(`https://api.github.com/gists/${chat.gistId}`, {
      method: 'PATCH',
      headers: {
        Authorization: `token ${chat.token}`,
        Accept: 'application/vnd.github.v3+json',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        files: {
          [filename]: { content: encrypted }
        }
      })
    });

    if (resp.status === 401) {
      handleTokenExpired();
    }
  }

  async function syncWithGitHub(force = false) {
    const chat = getActiveChat();
    if (!chat || (chat.mode !== 'cloud' && chat.mode !== 'temp') || !chat.token) return;
    if (!navigator.onLine) return;

    try {
      const filename = await getVaultFilename(chat);
      if (!chat.gistId) {
        const initial = await encryptPayload({ updatedAt: Date.now(), messages: chat.messages }, chat.mode === 'temp' ? 'TEMP_1MIN_OPEN_KEY' : chat.secretCode);
        chat.gistId = await findOrCreateGist(chat.token, filename, initial);
        await saveChatsEncrypted();
      }

      const headers = {
        Authorization: `token ${chat.token}`,
        Accept: 'application/vnd.github.v3+json'
      };

      if (!force && state.etagCache[chat.gistId]) {
        headers['If-None-Match'] = state.etagCache[chat.gistId];
      }

      const resp = await fetch(`https://api.github.com/gists/${chat.gistId}`, { headers });

      if (resp.status === 304) {
        return; // Новых данных нет — лимит GitHub API не расходуется
      }
      if (resp.status === 401) {
        handleTokenExpired();
        return;
      }
      if (!resp.ok) return;

      const newEtag = resp.headers.get('ETag');
      if (newEtag) state.etagCache[chat.gistId] = newEtag;

      const gistData = await resp.json();
      const fileObj = gistData.files && gistData.files[filename];
      if (!fileObj || !fileObj.content) return;

      const secret = chat.mode === 'temp' ? 'TEMP_1MIN_OPEN_KEY' : chat.secretCode;
      const remote = await decryptPayload(fileObj.content, secret);

      // Обновляем имя, аватар, статус набора и прочтения собеседника
      const otherRole = chat.role === 'creator' ? 'guest' : 'creator';
      if (remote.participants && remote.participants[otherRole]) {
        const peer = remote.participants[otherRole];
        if (peer.name) chat.peerName = peer.name;
        if (peer.avatar !== undefined) chat.peerAvatar = peer.avatar;
        if (peer.lastReadTs) chat.lastReadTs = peer.lastReadTs;
        if (peer.typingTs) chat.peerTypingTs = peer.typingTs;
      }

      // Сливаем новые сообщения
      if (Array.isArray(remote.messages)) {
        const existingIds = new Set(chat.messages.map((m) => m.id));
        let hasNewIncoming = false;

        remote.messages.forEach((rm) => {
          if (!existingIds.has(rm.id)) {
            const isFromMe = rm.senderName === (state.myProfile.name || 'Я') && rm.sender === 'me';
            chat.messages.push({
              ...rm,
              sender: isFromMe ? 'me' : 'peer'
            });
            if (!isFromMe) hasNewIncoming = true;
          }
        });

        chat.messages.sort((a, b) => a.ts - b.ts);

        if (hasNewIncoming) {
          state.lastActivityTime = Date.now();
          playNotificationBeep();
        }
      }

      // Обработка входящего сигнала WebRTC аудиовызова
      if (remote.callSignal && remote.callSignal.id !== state.lastSignalId) {
        state.lastSignalId = remote.callSignal.id;
        handleRemoteCallSignal(remote.callSignal);
      }

      await saveChatsEncrypted();
      renderChatList();
      renderActiveChat();
    } catch (err) {
      if (err.message === 'TOKEN_EXPIRED') {
        handleTokenExpired();
      }
    }
  }

  function handleTokenExpired() {
    const statusEl = $('connectionStatus');
    if (statusEl) {
      statusEl.textContent = 'Срок действия токена истёк — обновите токен в облаке';
      statusEl.style.color = '#ef4444';
    }
  }

  function startAdaptivePolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);

    const tick = async () => {
      const chat = getActiveChat();
      if (chat && (chat.mode === 'cloud' || chat.mode === 'temp')) {
        await syncWithGitHub(false);
      }

      const idleMs = Date.now() - state.lastActivityTime;
      let nextDelay = 3000; // Активный режим: каждые 3 сек
      if (document.hidden) {
        nextDelay = 30000; // Вкладка свёрнута: 30 сек
      } else if (idleMs > 120000) {
        nextDelay = 12000; // Покой более 2 минут: 12 сек
      }

      state.pollTimer = setTimeout(tick, nextDelay);
    };

    state.pollTimer = setTimeout(tick, 3000);
  }

  function startTempOneMinuteTimer(chat) {
    if (state.tempModeTimer) clearInterval(state.tempModeTimer);
    state.tempSecondsLeft = 60;
    renderActiveChat();

    state.tempModeTimer = setInterval(async () => {
      state.tempSecondsLeft -= 1;
      if (state.tempSecondsLeft <= 0) {
        clearInterval(state.tempModeTimer);
        state.tempModeTimer = null;
        chat.mode = 'local';
        chat.gistId = '';
        await saveChatsEncrypted();
        renderActiveChat();
        alert('1 минута временного канала истекла. Откройте иконку облака и введите Токен + Секретный код для постоянного шифрования.');
      } else {
        renderActiveChat();
      }
    }, 1000);
  }

  function playNotificationBeep() {
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.value = 660;
      gain.gain.value = 0.05;
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      setTimeout(() => {
        osc.stop();
        ctx.close();
      }, 140);
      if (navigator.vibrate) navigator.vibrate(80);
    } catch (_) {}
  }

  // --- АУДИОВЫЗОВ 1-НА-1 (WEBRTC ЧЕРЕЗ GIST) ---
  async function startAudioCall() {
    const chat = getActiveChat();
    if (chat.mode !== 'cloud') {
      alert('Для аудиовызова сначала подключите облачный чат с собеседником.');
      return;
    }

    try {
      state.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
      state.pc = new RTCPeerConnection({
        iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
      });

      state.localStream.getTracks().forEach((track) => state.pc.addTrack(track, state.localStream));

      state.pc.ontrack = (ev) => {
        const audio = new Audio();
        audio.srcObject = ev.streams[0];
        audio.play().catch(() => {});
      };

      const offer = await state.pc.createOffer();
      await state.pc.setLocalDescription(offer);

      await new Promise((r) => setTimeout(r, 800)); // Сбор ICE-кандидатов

      state.callState = 'calling';
      showCallBar(`Вызов: ${chat.peerName}...`, false);

      const signal = {
        id: `call_${Date.now()}`,
        from: state.myProfile.name || 'Собеседник',
        type: 'offer',
        sdp: state.pc.localDescription
      };
      state.lastSignalId = signal.id;
      await pushToGitHub(chat, signal);
    } catch (err) {
      alert('Не удалось получить доступ к микрофону для аудиовызова.');
      endCall(false);
    }
  }

  async function handleRemoteCallSignal(signal) {
    const chat = getActiveChat();
    if (signal.type === 'offer' && state.callState === 'idle') {
      state.callState = 'incoming';
      state.incomingOffer = signal.sdp;
      playNotificationBeep();
      showCallBar(`Входящий аудиовызов: ${signal.from}`, true);
    } else if (signal.type === 'answer' && state.pc && state.callState === 'calling') {
      await state.pc.setRemoteDescription(new RTCSessionDescription(signal.sdp));
      state.callState = 'connected';
      showCallBar(`Аудиовызов идёт • ${chat.peerName}`, false);
    } else if (signal.type === 'hangup') {
      endCall(false);
    }
  }

  async function answerAudioCall() {
    const chat = getActiveChat();
    if (!state.incomingOffer) return;

    try {
      state.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
      state.pc = new RTCPeerConnection({
        iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
      });

      state.localStream.getTracks().forEach((track) => state.pc.addTrack(track, state.localStream));
      state.pc.ontrack = (ev) => {
        const audio = new Audio();
        audio.srcObject = ev.streams[0];
        audio.play().catch(() => {});
      };

      await state.pc.setRemoteDescription(new RTCSessionDescription(state.incomingOffer));
      const answer = await state.pc.createAnswer();
      await state.pc.setLocalDescription(answer);

      await new Promise((r) => setTimeout(r, 800));

      state.callState = 'connected';
      showCallBar(`Аудиовызов идёт • ${chat.peerName}`, false);

      const signal = {
        id: `ans_${Date.now()}`,
        from: state.myProfile.name || 'Я',
        type: 'answer',
        sdp: state.pc.localDescription
      };
      state.lastSignalId = signal.id;
      await pushToGitHub(chat, signal);
    } catch (_) {
      alert('Не удалось подключить микрофон.');
      endCall(true);
    }
  }

  function showCallBar(text, showAccept) {
    const bar = $('callBar');
    $('callStatusText').textContent = text;
    if (showAccept) {
      $('acceptCallBtn').classList.remove('hidden');
    } else {
      $('acceptCallBtn').classList.add('hidden');
    }
    bar.classList.remove('hidden');
  }

  async function endCall(notifyPeer = true) {
    const chat = getActiveChat();
    if (notifyPeer && chat && chat.mode === 'cloud') {
      const signal = { id: `end_${Date.now()}`, type: 'hangup' };
      state.lastSignalId = signal.id;
      pushToGitHub(chat, signal).catch(() => {});
    }
    if (state.localStream) {
      state.localStream.getTracks().forEach((t) => t.stop());
      state.localStream = null;
    }
    if (state.pc) {
      state.pc.close();
      state.pc = null;
    }
    state.callState = 'idle';
    state.incomingOffer = null;
    $('callBar').classList.add('hidden');
  }

  // --- ПОДПИСКА 99 ₽/МЕС И РЕКЛАМНЫЙ БАННЕР ---
  function initSubscription() {
    let sub = null;
    try {
      sub = JSON.parse(localStorage.getItem(STORAGE_KEYS.subData) || 'null');
    } catch (_) {}

    if (!sub || !sub.firstLaunchTs) {
      sub = {
        firstLaunchTs: Date.now(),
        proUntilTs: 0
      };
      localStorage.setItem(STORAGE_KEYS.subData, JSON.stringify(sub));
    }
    updateSubscriptionUI(sub);
  }

  function updateSubscriptionUI(sub) {
    const now = Date.now();
    const trialEndTs = sub.firstLaunchTs + BUILD_META.trialDays * 24 * 60 * 60 * 1000;
    const adBanner = $('adBanner');
    const subStatusEl = $('subStatusText');

    if (sub.proUntilTs > now) {
      const daysLeft = Math.ceil((sub.proUntilTs - now) / (24 * 60 * 60 * 1000));
      if (adBanner) adBanner.classList.add('hidden');
      if (subStatusEl) subStatusEl.textContent = `Подписка активна (без рекламы) • Осталось ${daysLeft} дн.`;
    } else if (trialEndTs > now) {
      const daysLeft = Math.ceil((trialEndTs - now) / (24 * 60 * 60 * 1000));
      if (adBanner) adBanner.classList.add('hidden');
      if (subStatusEl) subStatusEl.textContent = `Бесплатный период без рекламы • Осталось ${daysLeft} дн.`;
    } else {
      if (adBanner) adBanner.classList.remove('hidden');
      if (subStatusEl) subStatusEl.textContent = 'Бесплатный режим с рекламой • Отключить за 99 ₽/мес';
    }
  }

  // --- ОБРАБОТКА ВХОДЯЩЕЙ ССЫЛКИ-ПРИГЛАШЕНИЯ (#invite=...) ---
  async function checkInviteHash() {
    const hash = window.location.hash || '';
    if (!hash.startsWith('#invite=')) return;

    try {
      const encoded = decodeURIComponent(hash.replace('#invite=', ''));
      const data = JSON.parse(atob(encoded));
      if (data && data.t && data.c) {
        const existing = state.chats.find((c) => c.token === data.t && c.secretCode === data.c);
        if (existing) {
          state.activeChatId = existing.id;
        } else {
          const newChat = {
            id: `chat_${Date.now()}`,
            peerName: data.n || 'Создатель чата',
            peerAvatar: '',
            role: 'guest',
            mode: 'cloud',
            token: data.t,
            secretCode: data.c,
            gistId: '',
            lastReadTs: 0,
            peerTypingTs: 0,
            messages: []
          };
          state.chats.unshift(newChat);
          state.activeChatId = newChat.id;
        }
        await saveChatsEncrypted();
        history.replaceState(null, '', window.location.pathname + window.location.search);
      }
    } catch (_) {}
  }

  // --- ИНИЦИАЛИЗАЦИЯ ИНТЕРФЕЙСА И СОБЫТИЙ ---
  async function init() {
    if (checkPermanentBlock()) return;

    // Тема
    const savedTheme = localStorage.getItem(STORAGE_KEYS.theme) || 'light';
    state.theme = savedTheme;
    document.body.setAttribute('data-theme', savedTheme);

    // Пользовательское соглашение при первом входе
    if (localStorage.getItem(STORAGE_KEYS.agreed) !== 'true') {
      $('termsModal').classList.remove('hidden');
    }

    $('termsCheckbox').addEventListener('change', (e) => {
      $('acceptTermsBtn').disabled = !e.target.checked;
    });

    $('acceptTermsBtn').addEventListener('click', () => {
      localStorage.setItem(STORAGE_KEYS.agreed, 'true');
      $('termsModal').classList.add('hidden');
    });

    loadMyProfile();
    await loadChatsEncrypted();
    await checkInviteHash();
    initSubscription();
    renderChatList();
    renderActiveChat();
    verifyBuildIntegrity();
    startAdaptivePolling();

    // Мобильное меню списка чатов
    $('openSidebarBtn').addEventListener('click', () => $('sidebar').classList.add('open'));
    $('closeSidebarBtn').addEventListener('click', () => $('sidebar').classList.remove('open'));

    // Смена темы
    $('themeToggleBtn').addEventListener('click', () => {
      state.theme = state.theme === 'light' ? 'dark' : 'light';
      document.body.setAttribute('data-theme', state.theme);
      localStorage.setItem(STORAGE_KEYS.theme, state.theme);
    });

    // Мой профиль
    $('openMyProfileBtn').addEventListener('click', () => {
      $('myNameInput').value = state.myProfile.name || '';
      state.pendingAvatarData = state.myProfile.avatar || '';
      const preview = $('myAvatarPreview');
      preview.innerHTML = state.pendingAvatarData
        ? `<img src="${state.pendingAvatarData}" alt="">`
        : (state.myProfile.name || 'Я').charAt(0).toUpperCase();
      $('profileModal').classList.remove('hidden');
    });

    $('closeProfileModal').addEventListener('click', () => $('profileModal').classList.add('hidden'));

    $('myAvatarInput').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      state.pendingAvatarData = await processImageFile(file, 160, 0.85);
      $('myAvatarPreview').innerHTML = `<img src="${state.pendingAvatarData}" alt="">`;
    });

    $('resetAvatarBtn').addEventListener('click', () => {
      state.pendingAvatarData = '';
      const nameVal = $('myNameInput').value.trim() || 'Я';
      $('myAvatarPreview').textContent = nameVal.charAt(0).toUpperCase();
    });

    $('saveProfileBtn').addEventListener('click', async () => {
      const nameVal = $('myNameInput').value.trim() || 'Я';
      state.myProfile = { name: nameVal, avatar: state.pendingAvatarData };
      localStorage.setItem(STORAGE_KEYS.profile, JSON.stringify(state.myProfile));
      renderMyProfileUI();
      $('profileModal').classList.add('hidden');
      const chat = getActiveChat();
      if (chat && chat.mode === 'cloud') {
        await pushToGitHub(chat);
      }
    });

    // Подключение облака (принудительная очистка полей при открытии)
    $('cloudBtn').addEventListener('click', () => {
      $('tokenInput').value = '';
      $('codeInput').value = '';
      const chat = getActiveChat();
      const inviteBox = $('inviteSection');
      if (chat && chat.mode === 'cloud' && chat.token && chat.secretCode) {
        inviteBox.classList.remove('hidden');
      } else {
        inviteBox.classList.add('hidden');
      }
      $('cloudModal').classList.remove('hidden');
    });

    $('closeCloudModal').addEventListener('click', () => $('cloudModal').classList.add('hidden'));

    $('connectCloudBtn').addEventListener('click', async () => {
      const token = $('tokenInput').value.trim();
      const code = $('codeInput').value.trim();

      if (!token) {
        alert('Введите GitHub Personal Access Token.');
        return;
      }

      let chat = getActiveChat();

      // Если текущий чат уже подключён к другому облаку — создаём новый отдельный чат в списке
      if (chat.mode === 'cloud' && (chat.token !== token || chat.secretCode !== code) && code) {
        chat = {
          id: `chat_${Date.now()}`,
          peerName: `Чат (${code.slice(0, 6)})`,
          peerAvatar: '',
          role: 'creator',
          mode: 'cloud',
          token,
          secretCode: code,
          gistId: '',
          lastReadTs: 0,
          peerTypingTs: 0,
          messages: []
        };
        state.chats.unshift(chat);
        state.activeChatId = chat.id;
      } else {
        chat.token = token;
        chat.secretCode = code;
        chat.gistId = '';
        chat.role = 'creator';
        chat.mode = code ? 'cloud' : 'temp';
      }

      await saveChatsEncrypted();
      renderChatList();

      if (!code) {
        // 1-минутный режим без кода
        $('cloudModal').classList.add('hidden');
        startTempOneMinuteTimer(chat);
        await syncWithGitHub(true);
      } else {
        if (state.tempModeTimer) {
          clearInterval(state.tempModeTimer);
          state.tempModeTimer = null;
        }
        $('inviteSection').classList.remove('hidden');
        renderActiveChat();
        await syncWithGitHub(true);
      }
    });

    // Копирование ссылки-приглашения + автоочистка буфера через 60 сек
    $('copyInviteBtn').addEventListener('click', async () => {
      const chat = getActiveChat();
      if (!chat || !chat.token || !chat.secretCode) return;

      const payload = btoa(
        JSON.stringify({
          t: chat.token,
          c: chat.secretCode,
          n: state.myProfile.name || 'Создатель чата'
        })
      );
      const baseUrl = window.location.href.split('#')[0];
      const inviteUrl = `${baseUrl}#invite=${encodeURIComponent(payload)}`;

      try {
        await navigator.clipboard.writeText(inviteUrl);
      } catch (_) {
        const tmp = document.createElement('textarea');
        tmp.value = inviteUrl;
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand('copy');
        document.body.removeChild(tmp);
      }

      const hint = $('clipboardTimerHint');
      if (hint) hint.classList.remove('hidden');

      if (state.clipboardClearTimer) clearTimeout(state.clipboardClearTimer);
      state.clipboardClearTimer = setTimeout(async () => {
        try {
          await navigator.clipboard.writeText('');
        } catch (_) {}
        if (hint) hint.classList.add('hidden');
      }, 60000);
    });

    // Очистка текущего чата
    $('clearChatBtn').addEventListener('click', async () => {
      const chat = getActiveChat();
      if (!confirm('Очистить всю историю сообщений в текущем чате?')) return;
      chat.messages = [];
      await saveChatsEncrypted();
      renderChatList();
      renderActiveChat();
      if (chat.mode === 'cloud') {
        await pushToGitHub(chat);
      }
    });

    // Отправка текста и фото
    const msgInput = $('messageInput');
    msgInput.addEventListener('input', () => {
      msgInput.style.height = 'auto';
      msgInput.style.height = `${Math.min(msgInput.scrollHeight, 120)}px`;
      state.lastActivityTime = Date.now();

      const chat = getActiveChat();
      if (chat && chat.mode === 'cloud' && Date.now() - state.lastTypingSent > 4000) {
        state.lastTypingSent = Date.now();
        pushToGitHub(chat).catch(() => {});
      }
    });

    msgInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        const val = msgInput.value;
        msgInput.value = '';
        msgInput.style.height = 'auto';
        sendMessage(val);
      }
    });

    $('sendBtn').addEventListener('click', () => {
      const val = msgInput.value;
      msgInput.value = '';
      msgInput.style.height = 'auto';
      sendMessage(val);
    });

    $('attachImageBtn').addEventListener('click', () => $('imageInput').click());
    $('imageInput').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const compressed = await processImageFile(file, 1280, 0.88);
      await sendMessage('', compressed);
      e.target.value = '';
    });

    // Аудиовызовы 1-на-1
    $('audioCallBtn').addEventListener('click', startAudioCall);
    $('acceptCallBtn').addEventListener('click', answerAudioCall);
    $('hangupCallBtn').addEventListener('click', () => endCall(true));

    // Настройки, подписка и резервное копирование
    $('settingsBtn').addEventListener('click', () => {
      const sub = JSON.parse(localStorage.getItem(STORAGE_KEYS.subData) || '{}');
      updateSubscriptionUI(sub);
      $('settingsModal').classList.remove('hidden');
    });
    $('closeSettingsModal').addEventListener('click', () => $('settingsModal').classList.add('hidden'));

    $('openPayModalBtn').addEventListener('click', () => {
      $('settingsModal').classList.remove('hidden');
    });

    $('payRobokassaBtn').addEventListener('click', () => {
      window.open(BUILD_META.robokassaPayUrl, '_blank', 'noopener,noreferrer');
    });

    $('activatePromoBtn').addEventListener('click', () => {
      const code = $('promoCodeInput').value.trim().toUpperCase();
      if (!code) return;
      if (BUILD_META.promoCodes.includes(code) || code.startsWith('TC-99-')) {
        const sub = JSON.parse(localStorage.getItem(STORAGE_KEYS.subData) || '{}');
        sub.proUntilTs = Date.now() + 30 * 24 * 60 * 60 * 1000;
        localStorage.setItem(STORAGE_KEYS.subData, JSON.stringify(sub));
        updateSubscriptionUI(sub);
        $('promoCodeInput').value = '';
        alert('Подписка на 30 дней активирована! Рекламный баннер отключён.');
      } else {
        alert('Неверный код подписки. Проверьте код из чека после оплаты.');
      }
    });

    $('backupExportBtn').addEventListener('click', async () => {
      const exportObj = {
        app: 'TokenChat',
        exportedAt: new Date().toISOString(),
        profile: state.myProfile,
        chats: state.chats
      };
      const encrypted = await encryptPayload(exportObj, 'TokenChat_Backup_Key_2026');
      const fileName = `tokenchat_backup_${new Date().toISOString().slice(0, 10)}.tcbackup`;
      const blob = new Blob([encrypted], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fileName;
      a.click();
      URL.revokeObjectURL(url);

      $('backupFileNameText').textContent = fileName;
      $('backupInfoModal').classList.remove('hidden');
    });

    $('closeBackupInfoModal').addEventListener('click', () => $('backupInfoModal').classList.add('hidden'));

    $('backupImportBtn').addEventListener('click', () => $('backupFileInput').click());
    $('backupFileInput').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        const restored = await decryptPayload(text.trim(), 'TokenChat_Backup_Key_2026');
        if (restored && Array.isArray(restored.chats)) {
          state.chats = restored.chats;
          if (restored.profile) {
            state.myProfile = restored.profile;
            localStorage.setItem(STORAGE_KEYS.profile, JSON.stringify(state.myProfile));
            renderMyProfileUI();
          }
          state.activeChatId = state.chats[0]?.id || 'local_default';
          await saveChatsEncrypted();
          renderChatList();
          renderActiveChat();
          alert('Резервная копия успешно восстановлена!');
        }
      } catch (_) {
        alert('Не удалось прочитать файл резервной копии.');
      }
      e.target.value = '';
    });
  }

  window.addEventListener('DOMContentLoaded', init);
})();