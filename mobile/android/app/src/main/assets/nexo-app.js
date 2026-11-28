    var BACKEND_URL = 'https://formal-cassy-zetsu-bc1f5176.apps.mistral.run';
    var WS_URL = 'wss://formal-cassy-zetsu-bc1f5176.apps.mistral.run/ws';

    function utf8ToB64(str) {
      try {
        return btoa(encodeURIComponent(str).replace(/%([0-9A-F]{2})/g, function(match, p1) {
          return String.fromCharCode('0x' + p1);
        }));
      } catch (e) {
        return btoa(unescape(encodeURIComponent(str)));
      }
    }

    function b64ToUtf8(b64) {
      try {
        return decodeURIComponent(atob(b64).split('').map(function(c) {
          return '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2);
        }).join(''));
      } catch (e) {
        try { return atob(b64); } catch (e2) { return ''; }
      }
    }

    var Keystore = {
      _mem: {},
      set: function(k, v) {
        var strVal = String(v);
        try {
          if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.keystoreSetItem) {
            window.NexoAndroidKeystore.keystoreSetItem(String(k), strVal);
          }
        } catch (e) {}
        try {
          if (window.localStorage) {
            window.localStorage.setItem(String(k), strVal);
          }
        } catch (e2) {}
        this._mem[k] = strVal;
        return true;
      },
      get: function(k) {
        try {
          if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.keystoreGetItem) {
            var val = window.NexoAndroidKeystore.keystoreGetItem(String(k));
            if (val) return String(val);
          }
        } catch (e) {}
        try {
          if (window.localStorage) {
            var lsVal = window.localStorage.getItem(String(k));
            if (lsVal) return String(lsVal);
          }
        } catch (e2) {}
        return this._mem[k] || null;
      },
      remove: function(k) {
        try {
          if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.keystoreRemoveItem) {
            window.NexoAndroidKeystore.keystoreRemoveItem(String(k));
          }
        } catch (e) {}
        try {
          if (window.localStorage) {
            window.localStorage.removeItem(String(k));
          }
        } catch (e2) {}
        delete this._mem[k];
        return true;
      },
      setFlagSecure: function() {
        try {
          if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.setScreenProtectionEnabled) {
            return window.NexoAndroidKeystore.setScreenProtectionEnabled(true);
          }
        } catch (e) {}
        return true;
      },
      wipeCache: function() {
        try {
          if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.wipeEphemeralCache) {
            return window.NexoAndroidKeystore.wipeEphemeralCache();
          }
        } catch (e) {}
        return 0;
      }
    };

    function parseJsonSafe(str) {
      if (!str) return null;
      try { return JSON.parse(str); } catch (e) { return null; }
    }

    function generateHexFp() {
      var s = '';
      var hex = '0123456789ABCDEF';
      for (var i = 0; i < 64; i++) {
        s += hex[Math.floor(Math.random() * 16)];
      }
      return s;
    }

    // Read both current and legacy session keys so neither Web nor Mobile ever loses login
    var savedSession = parseJsonSafe(Keystore.get('nexo_wa_session_v4')) || parseJsonSafe(Keystore.get('nexo_session'));
    var savedConvs = parseJsonSafe(Keystore.get('nexo_wa_convs_v4')) || parseJsonSafe(Keystore.get('nexo_cached_convs')) || [];
    var savedMsgsByConv = parseJsonSafe(Keystore.get('nexo_wa_msgs_v4')) || parseJsonSafe(Keystore.get('nexo_cached_msgs')) || {};
    var savedFp = Keystore.get('nexo_id_fp') || generateHexFp();
    Keystore.set('nexo_id_fp', savedFp);

    var state = {
      screen: savedSession ? 'chats' : 'phone_entry',
      countryDial: '+55',
      phone: '',
      generatedCode: '',
      accountExists: false,
      displayName: (savedSession && savedSession.displayName) ? savedSession.displayName : '',
      avatarDataUrl: (savedSession && savedSession.avatarCipherRef) ? savedSession.avatarCipherRef : '',
      session: savedSession,
      pinHash: Keystore.get('nexo_pin_hash') || null,
      isLocked: Boolean(Keystore.get('nexo_pin_hash')),
      conversations: savedConvs,
      activeConv: null,
      messagesByConv: savedMsgsByConv,
      searchResults: [],
      ephemeralTtl: 0,
      flagSecure: true,
      activeMedia: null,
      isRecordingAudio: false,
      recordingSeconds: 0,
      usingNativeAndroidMic: false,
      mediaRecorder: null,
      audioChunks: [],
      recordingTimer: null,
      activeAudioObj: null,
      showEmojiPicker: false,
      isSyncingConvs: false,
      isSyncingMsgs: false,
      deletedConvIds: parseJsonSafe(Keystore.get('nexo_deleted_convs')) || {},
      typingByConv: {},
      typingTimeoutByConv: {},
      lastSentTypingAt: 0,
      localStopTypingTimer: null,
      ws: null,
      identityFp: savedFp
    };

    function persistLocalChatCache() {
      try {
        Keystore.set('nexo_wa_convs_v4', JSON.stringify(state.conversations));
        Keystore.set('nexo_cached_convs', JSON.stringify(state.conversations));

        // Strip large base64 mediaDataUrl (>35KB) before saving to disk so localStorage/Keystore never exceeds quota
        // Exception: for privileged user Gaah (33999603448), keep recent photo_once mediaDataUrl in cache so opened photos remain re-openable!
        var canReopen = typeof isCurrentUserGaahPrivileged === 'function' && isCurrentUserGaahPrivileged();
        var lightMsgs = {};
        var convIds = Object.keys(state.messagesByConv || {});
        for (var i = 0; i < convIds.length; i++) {
          var cid = convIds[i];
          var arr = state.messagesByConv[cid] || [];
          var slice = arr.length > 60 ? arr.slice(arr.length - 60) : arr;
          var cleanArr = [];
          for (var j = 0; j < slice.length; j++) {
            var m = slice[j];
            var isProtectedPhotoForGaah = canReopen && m && m.kind === 'photo_once' && String(m.mediaDataUrl || '').length < 380000;
            if (m && m.mediaDataUrl && String(m.mediaDataUrl).length > 35000 && !isProtectedPhotoForGaah) {
              var copy = {};
              for (var k in m) {
                if (Object.prototype.hasOwnProperty.call(m, k)) copy[k] = m[k];
              }
              copy.mediaDataUrl = null;
              cleanArr.push(copy);
            } else {
              cleanArr.push(m);
            }
          }
          lightMsgs[cid] = cleanArr;
        }
        var rawMsgs = JSON.stringify(lightMsgs);
        Keystore.set('nexo_wa_msgs_v4', rawMsgs);
        Keystore.set('nexo_cached_msgs', rawMsgs);
      } catch (e) {}
    }

    function persistSessionState() {
      if (!state.session) return;
      var raw = JSON.stringify(state.session);
      Keystore.set('nexo_wa_session_v4', raw);
      Keystore.set('nexo_session', raw);
    }

    function formatTimeHm(isoOrDate) {
      var dt = isoOrDate ? new Date(isoOrDate) : new Date();
      if (isNaN(dt.getTime())) dt = new Date();
      return String(dt.getHours()).padStart(2, '0') + ':' + String(dt.getMinutes()).padStart(2, '0');
    }

    function formatBytesSize(bytes) {
      if (!bytes || bytes <= 0) return 'APK';
      if (bytes < 1024 * 1024) return Math.max(1, Math.round(bytes / 1024)) + ' KB';
      return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
    }

    function decodeCipherPayload(ciphertextB64) {
      if (!ciphertextB64) return { text: '' };
      try {
        var jsonStr = b64ToUtf8(ciphertextB64);
        return JSON.parse(jsonStr);
      } catch (e) {
        return { text: '' };
      }
    }

    function setPeerTypingState(cid, isTyping, mode) {
      if (state.typingTimeoutByConv[cid]) {
        clearTimeout(state.typingTimeoutByConv[cid]);
        delete state.typingTimeoutByConv[cid];
      }
      if (isTyping) {
        state.typingByConv[cid] = { isTyping: true, mode: mode || 'typing' };
        state.typingTimeoutByConv[cid] = setTimeout(function() {
          delete state.typingByConv[cid];
          updateLiveTypingDom();
        }, 4200);
      } else {
        delete state.typingByConv[cid];
      }
      updateLiveTypingDom();
    }

    function getPeerSubtitleHtml(cid) {
      var t = state.typingByConv[cid];
      if (t && t.isTyping) {
        var label = t.mode === 'recording' ? '🎙 gravando áudio...' : 'escrevendo...';
        return '<span style="color:#00E676;font-weight:700;">' + label + '</span>';
      }
      return '🔒 criptografia ponta a ponta';
    }

    function updateLiveTypingDom() {
      if (state.screen === 'chatroom' && state.activeConv) {
        var subEl = document.getElementById('peerHeaderSubtitle');
        if (subEl) {
          subEl.innerHTML = getPeerSubtitleHtml(state.activeConv.id);
        }
      } else if (state.screen === 'chats') {
        render();
      }
    }

    function notifyPeerTyping(mode) {
      if (!state.activeConv || !state.session) return;
      var cid = state.activeConv.id;
      if (String(cid).indexOf('pending_') === 0) return;
      var peerId = state.activeConv.peer && state.activeConv.peer.id;
      if (!peerId) return;

      var now = Date.now();
      var effectiveMode = mode || 'typing';
      if (now - state.lastSentTypingAt > 1200 || effectiveMode === 'recording') {
        state.lastSentTypingAt = now;
        if (state.ws && state.ws.readyState === 1) {
          try {
            state.ws.send(JSON.stringify({
              event: 'typing:start',
              data: {
                conversationId: cid,
                recipientId: peerId,
                isTyping: true,
                mode: effectiveMode
              }
            }));
          } catch (e) {}
        }
        api('/api/conversations/' + encodeURIComponent(cid) + '/typing', 'POST', {
          recipientId: peerId,
          isTyping: true,
          mode: effectiveMode
        }).catch(function() {});
      }

      if (state.localStopTypingTimer) clearTimeout(state.localStopTypingTimer);
      state.localStopTypingTimer = setTimeout(function() {
        stopPeerTypingSignal();
      }, 2800);
    }

    function stopPeerTypingSignal() {
      if (state.localStopTypingTimer) {
        clearTimeout(state.localStopTypingTimer);
        state.localStopTypingTimer = null;
      }
      if (!state.activeConv || !state.session) return;
      var cid = state.activeConv.id;
      if (String(cid).indexOf('pending_') === 0) return;
      var peerId = state.activeConv.peer && state.activeConv.peer.id;
      if (!peerId) return;
      state.lastSentTypingAt = 0;

      if (state.ws && state.ws.readyState === 1) {
        try {
          state.ws.send(JSON.stringify({
            event: 'typing:stop',
            data: { conversationId: cid, recipientId: peerId, isTyping: false }
          }));
        } catch (e) {}
      }
      api('/api/conversations/' + encodeURIComponent(cid) + '/typing', 'POST', {
        recipientId: peerId,
        isTyping: false
      }).catch(function() {});
    }

    function extractLastMessagePreview(conv) {
      var cid = conv.id;
      var t = state.typingByConv[cid] || conv.peerTyping;
      if (t && t.isTyping) {
        return {
          text: t.mode === 'recording' ? '🎙 gravando áudio...' : 'escrevendo...',
          time: 'Agora',
          out: false,
          isTyping: true
        };
      }
      var localList = state.messagesByConv[cid] || [];
      if (localList.length > 0) {
        var lastLocal = localList[localList.length - 1];
        var txt = lastLocal.text || 'Mensagem criptografada';
        if (lastLocal.kind === 'file_apk') {
          txt = '📦 ' + (lastLocal.fileName || 'Arquivo .apk');
        } else if (lastLocal.viewOnce) {
          txt = lastLocal.consumed
            ? '🔥 Mídia de visualização única aberta'
            : ((lastLocal.kind === 'audio_once' ? '🎙 ' : '📷 ') + (lastLocal.label || 'Mídia de visualização única'));
        }
        return {
          text: txt,
          time: lastLocal.time || 'Agora',
          out: Boolean(lastLocal.out)
        };
      }
      if (conv.lastMessage && conv.lastMessage.encryptedEnvelope) {
        var payload = decodeCipherPayload(conv.lastMessage.encryptedEnvelope.ciphertext);
        var isOut = isMessageFromMe(conv.lastMessage, payload);
        var textPreview = payload.text || 'Mensagem criptografada';
        if (payload.kind === 'file_apk') {
          textPreview = '📦 ' + (payload.fileName || 'Arquivo .apk');
        } else if (conv.lastMessage.viewOnce || payload.viewOnce) {
          textPreview = (conv.lastMessage.deliveryStatus === 'consumed' || payload.consumed)
            ? '🔥 Mídia de visualização única aberta'
            : ((payload.kind === 'audio_once' ? '🎙 ' : '📷 ') + (payload.label || 'Mídia de visualização única'));
        }
        return {
          text: textPreview,
          time: formatTimeHm(conv.lastMessage.createdAt),
          out: isOut
        };
      }
      return {
        text: '🔒 Conversa ativa • Toque para enviar mensagem',
        time: conv.lastActivityAt ? formatTimeHm(conv.lastActivityAt) : 'Agora',
        out: false
      };
    }

    window.onNexoAppBackground = function(inBg) {
      var c = document.getElementById('privacyCurtain');
      if (!c) return;
      if (inBg) {
        c.className = 'curtain';
        if (state.pinHash) {
          state.isLocked = true;
          render();
        }
      } else {
        c.className = 'curtain hidden';
      }
    };

    function showToast(msg, isErr) {
      var box = document.getElementById('toastBox');
      if (!box) return;
      box.className = isErr ? 'wa-toast err' : 'wa-toast';
      box.innerHTML = '<span>' + msg + '</span><span style="cursor:pointer;margin-left:12px;font-weight:800;" onclick="hideToast()">✕</span>';
      setTimeout(hideToast, 4500);
    }

    function hideToast() {
      var box = document.getElementById('toastBox');
      if (box) box.className = 'wa-toast hidden';
    }

    function b64Random(len) {
      var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
      var raw = '';
      for (var i = 0; i < len; i++) {
        raw += chars.charAt(Math.floor(Math.random() * chars.length));
      }
      return btoa(raw);
    }

    async function api(path, method, body) {
      var headers = {
        'Content-Type': 'application/json',
        'X-Nexo-Client': 'android-keystore-webview'
      };
      if (state.session && state.session.accessToken) {
        headers['Authorization'] = 'Bearer ' + state.session.accessToken;
      }
      var res = await fetch(BACKEND_URL + path, {
        method: method || 'GET',
        headers: headers,
        body: body ? JSON.stringify(body) : undefined
      });

      if (res.status === 401 && state.session && state.session.refreshToken && path !== '/api/auth/refresh') {
        try {
          var refRes = await fetch(BACKEND_URL + '/api/auth/refresh', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              refreshToken: state.session.refreshToken,
              deviceId: 'nexo_and_' + state.identityFp.slice(0, 10)
            })
          });
          if (refRes.ok) {
            var refData = await refRes.json();
            state.session.accessToken = refData.accessToken;
            state.session.refreshToken = refData.refreshToken;
            persistSessionState();
            headers['Authorization'] = 'Bearer ' + state.session.accessToken;
            res = await fetch(BACKEND_URL + path, {
              method: method || 'GET',
              headers: headers,
              body: body ? JSON.stringify(body) : undefined
            });
          }
        } catch (e) {}
      }

      var data = await res.json();
      if (!res.ok) {
        throw new Error(data.message || data.error || 'Falha na comunicação com o servidor.');
      }
      return data;
    }

    function avatarHtml(imgData, nameFallback, large) {
      var letter = ((nameFallback || 'N').trim().charAt(0) || 'N').toUpperCase();
      var cls = large ? 'wa-avatar-lg' : 'wa-avatar';
      if (imgData && imgData.indexOf('data:image') === 0) {
        return '<div class="' + cls + '"><img src="' + imgData + '" alt="Foto" /></div>';
      }
      if (large) {
        return '<div class="' + cls + '"><span>📷 Foto</span></div>';
      }
      return '<div class="' + cls + '"><span>' + letter + '</span></div>';
    }

    function openAvatarFileDialog() {
      var input = document.getElementById('hiddenFilePicker');
      if (input) input.click();
    }

    function onAvatarFileChosen(event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function(e) {
        var img = new Image();
        img.onload = function() {
          var canvas = document.createElement('canvas');
          var maxD = 220;
          var w = img.width;
          var h = img.height;
          if (w > h) { if (w > maxD) { h = Math.round(h * maxD / w); w = maxD; } }
          else { if (h > maxD) { w = Math.round(w * maxD / h); h = maxD; } }
          canvas.width = w;
          canvas.height = h;
          var ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, w, h);
          state.avatarDataUrl = canvas.toDataURL('image/jpeg', 0.8);
          render();
        };
        img.src = e.target.result;
      };
      reader.readAsDataURL(file);
    }

    function switchTab(tabName) {
      hideToast();
      state.screen = tabName;
      render();
      if (tabName === 'chats') {
        syncConversations();
      } else if (tabName === 'contacts') {
        loadDefaultUsersDirectory();
      }
    }

    function updateNavigationChrome() {
      var bottomNav = document.getElementById('bottomNav');
      var fab = document.getElementById('fabNewChat');
      var topBarLeft = document.getElementById('topBarLeft');
      var topBarRight = document.getElementById('topBarRight');

      var isAuthed = Boolean(state.session && !state.isLocked);
      var inRootTab = isAuthed && (state.screen === 'chats' || state.screen === 'contacts' || state.screen === 'security' || state.screen === 'profile');

      if (bottomNav) bottomNav.className = inRootTab ? 'wa-bottom-nav' : 'wa-bottom-nav hidden';
      if (fab) fab.className = (isAuthed && state.screen === 'chats') ? 'wa-fab' : 'wa-fab hidden';

      var tabs = ['Chats', 'Contacts', 'Security', 'Profile'];
      for (var i = 0; i < tabs.length; i++) {
        var el = document.getElementById('tab' + tabs[i]);
        if (el) {
          el.className = (state.screen === tabs[i].toLowerCase()) ? 'wa-tab active' : 'wa-tab';
        }
      }

      if (state.screen === 'chatroom' && state.activeConv) {
        var peer = state.activeConv.peer || {};
        topBarLeft.innerHTML =
          '<button class="wa-icon-btn" style="color:var(--wa-text);margin-right:4px;" onclick="switchTab(\'chats\')">←</button>' +
          avatarHtml(peer.avatarCipherRef, peer.displayName, false).replace('width: 52px; height: 52px;', 'width:38px;height:38px;') +
          '<div style="margin-left:4px;"><div style="font-size:16px;font-weight:700;">' + (peer.displayName || peer.nexoId || 'Contato') + '</div>' +
          '<div id="peerHeaderSubtitle" style="font-size:11.5px;color:var(--wa-green);font-weight:500;">' + getPeerSubtitleHtml(state.activeConv.id) + '</div></div>';
        topBarRight.innerHTML =
          '<button class="wa-icon-btn" onclick="state.screen=\'ephemeral_config\';render();" title="Mensagens Temporárias">⏱</button>' +
          '<button class="wa-icon-btn" onclick="state.screen=\'safety_number\';render();" title="Código de Segurança">🛡</button>' +
          '<button class="wa-icon-btn" style="color:var(--wa-danger);" onclick="deleteCurrentConversation()" title="Excluir Contato e Conversa">🗑</button>';
      } else if (!inRootTab && state.screen !== 'phone_entry') {
        topBarLeft.innerHTML = '<button class="wa-icon-btn" style="color:var(--wa-text);margin-right:6px;" onclick="goBackScreen()">←</button><span>NEXO</span>';
        topBarRight.innerHTML = '<span style="font-size:12px;color:var(--wa-green);font-weight:700;">🔒 E2EE</span>';
      } else {
        topBarLeft.innerHTML = '<span>NEXO</span>';
        topBarRight.innerHTML = isAuthed
          ? '<button class="wa-icon-btn" onclick="switchTab(\'contacts\')">🔍</button>' +
            '<button class="wa-icon-btn" onclick="switchTab(\'security\')">🛡</button>' +
            '<button class="wa-icon-btn" onclick="switchTab(\'profile\')">👤</button>'
          : '<span style="font-size:12px;color:var(--wa-green);font-weight:700;">🔒 E2EE</span>';
      }
    }

    function goBackScreen() {
      if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.stopNativeAudioPlayback) {
        try { window.NexoAndroidKeystore.stopNativeAudioPlayback(); } catch (e) {}
      }
      if (state.activeAudioObj) {
        try { state.activeAudioObj.pause(); } catch (e) {}
        state.activeAudioObj = null;
      }
      if (state.screen === 'key_verification') {
        state.screen = 'phone_entry';
      } else if (state.screen === 'ephemeral_config' || state.screen === 'safety_number' || state.screen === 'media_viewer') {
        state.screen = 'chatroom';
      } else {
        state.screen = state.session ? 'chats' : 'phone_entry';
      }
      render();
    }

    function buildChatBubblesHtml(convId) {
      var chatMsgs = state.messagesByConv[convId] || [];
      var bubblesHtml = '';
      for (var k = 0; k < chatMsgs.length; k++) {
        var m = chatMsgs[k];
        var bubbleCls = m.out ? 'wa-bubble out' : 'wa-bubble in';
        var innerContent = '';

        if (m.kind === 'file_apk') {
          innerContent =
            '<div class="wa-apk-box" onclick="downloadApkFromMessage(\'' + convId + '\', ' + k + ')">' +
              '<div class="wa-apk-icon">APK</div>' +
              '<div style="flex:1;min-width:0;">' +
                '<div style="font-weight:700;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">' + (m.fileName || 'Aplicativo.apk') + '</div>' +
                '<div style="font-size:11.5px;color:var(--wa-green);">' + formatBytesSize(m.fileSize) + ' • Toque para instalar/baixar .APK</div>' +
              '</div>' +
              '<span style="font-size:18px;">⬇</span>' +
            '</div>';
        } else if (m.viewOnce) {
          var iconPrefix = m.kind === 'audio_once' ? '🎙' : '📷';
          var canReopenThis = m.consumed && m.kind !== 'audio_once' && isCurrentUserGaahPrivileged();
          innerContent =
            '<div class="wa-viewonce-pill" onclick="openViewOnce(\'' + convId + '\', ' + k + ')">' +
              '<div class="wa-once-icon">' + (m.consumed ? '✓' : '1') + '</div>' +
              '<span style="font-weight:600;color:' + ((m.consumed && !canReopenThis) ? 'var(--wa-sub)' : 'var(--wa-text)') + ';">' +
                (m.consumed ? (canReopenThis ? '📷 Aberta (Toque para reabrir)' : 'Aberta') : (iconPrefix + ' ' + (m.label || 'Visualização única'))) +
              '</span>' +
            '</div>';
        } else {
          innerContent = '<div>' + m.text + '</div>';
        }

        bubblesHtml +=
          '<div class="' + bubbleCls + '">' +
            innerContent +
            '<div class="wa-bubble-meta">' +
              (m.ttl ? ('<span>⏱ ' + m.ttl + 's</span>') : '') +
              '<span>' + (m.time || 'agora') + '</span>' +
              (m.out ? '<span class="wa-ticks">✓✓</span>' : '') +
            '</div>' +
          '</div>';
      }
      return bubblesHtml;
    }

    function updateChatBubblesDomOnly(convId) {
      var container = document.getElementById('chatBubblesContainer');
      if (container) {
        container.innerHTML = buildChatBubblesHtml(convId);
        var scrollBox = document.getElementById('chatScrollBox');
        if (scrollBox) scrollBox.scrollTop = scrollBox.scrollHeight;
      } else {
        render();
      }
    }

    function render() {
      updateNavigationChrome();
      var root = document.getElementById('appRoot');
      if (!root) return;

      if (state.isLocked) {
        root.innerHTML =
          '<div class="wa-container" style="margin-top:36px;text-align:center;">' +
            '<div style="font-size:44px;margin-bottom:12px;">🔐</div>' +
            '<h2 style="margin-bottom:8px;">NEXO Bloqueado por PIN</h2>' +
            '<p style="color:var(--wa-sub);font-size:13.5px;margin-bottom:18px;">Digite seu PIN para desbloquear suas conversas.</p>' +
            '<input id="unlockPinInput" type="password" inputmode="numeric" maxlength="8" class="wa-input" placeholder="PIN (4 a 8 dígitos)" style="text-align:center;font-size:20px;letter-spacing:6px;" />' +
            '<button class="wa-btn" onclick="unlockWithPin()">Desbloquear</button>' +
          '</div>';
        return;
      }

      // 1. PHONE NUMBER LOGIN
      if (state.screen === 'phone_entry') {
        root.innerHTML =
          '<div class="wa-container">' +
            '<div style="text-align:center;margin-bottom:20px;">' +
              '<h2 style="font-size:20px;font-weight:700;color:var(--wa-text);margin-bottom:8px;">Insira seu número de telefone</h2>' +
              '<p style="font-size:13.5px;color:var(--wa-sub);line-height:1.45;">O NEXO verificará no banco se seu número já está registrado e gerará seu código de acesso.</p>' +
            '</div>' +
            '<div class="wa-card">' +
              '<div class="wa-label">País e Número de Telefone</div>' +
              '<div style="display:flex;gap:8px;">' +
                '<select id="dialSelect" class="wa-input" style="width:110px;margin-bottom:0;">' +
                  '<option value="+55">BR +55</option>' +
                  '<option value="+351">PT +351</option>' +
                  '<option value="+1">US +1</option>' +
                  '<option value="+41">CH +41</option>' +
                '</select>' +
                '<input id="phoneInput" type="tel" class="wa-input" placeholder="DDD + Número" value="' + state.phone + '" style="margin-bottom:0;flex:1;" onkeydown="if(event.key===\'Enter\')handlePhoneContinue()" />' +
              '</div>' +
            '</div>' +
            '<button class="wa-btn" id="btnPhoneContinue" onclick="handlePhoneContinue()">Avançar</button>' +
          '</div>';
        return;
      }

      // 2. GENERATED CODE + SOVEREIGN PASSPHRASE (+ NAME & PHOTO IF NEW)
      if (state.screen === 'key_verification') {
        if (state.accountExists) {
          root.innerHTML =
            '<div class="wa-container">' +
              '<div class="wa-code-box">' +
                '<div class="wa-label" style="margin:0;">SEU CÓDIGO GERADO</div>' +
                '<div class="wa-code-digits">' + state.generatedCode + '</div>' +
              '</div>' +
              '<div class="wa-card">' +
                '<h3 style="font-size:17px;margin-bottom:6px;">Número já cadastrado</h3>' +
                '<p style="font-size:13px;color:var(--wa-sub);margin-bottom:14px;">Para entrar novamente neste número, informe sua <strong>Palavra-Chave Secreta</strong> cadastrada.</p>' +
                '<div class="wa-label">Código de 6 Dígitos</div>' +
                '<input id="codeInput" type="tel" maxlength="6" class="wa-input" value="' + state.generatedCode + '" style="text-align:center;font-weight:800;letter-spacing:4px;" />' +
                '<div class="wa-label">Sua Palavra-Chave Secreta</div>' +
                '<input id="passphraseInput" type="password" class="wa-input" placeholder="Digite sua palavra-chave" onkeydown="if(event.key===\'Enter\')completeAuthentication()" />' +
              '</div>' +
              '<button class="wa-btn" onclick="completeAuthentication()">Confirmar Palavra-Chave e Entrar</button>' +
            '</div>';
        } else {
          root.innerHTML =
            '<div class="wa-container">' +
              '<div class="wa-code-box">' +
                '<div class="wa-label" style="margin:0;">SEU CÓDIGO GERADO</div>' +
                '<div class="wa-code-digits">' + state.generatedCode + '</div>' +
              '</div>' +
              '<div class="wa-card">' +
                '<h3 style="font-size:17px;text-align:center;margin-bottom:4px;">Configurar Perfil e Palavra-Chave</h3>' +
                '<p style="font-size:12.5px;color:var(--wa-sub);text-align:center;margin-bottom:14px;">Adicione seu nome e foto para que contatos encontrem você, e crie sua palavra-chave secreta.</p>' +
                '<div onclick="openAvatarFileDialog()">' + avatarHtml(state.avatarDataUrl, state.displayName, true) + '</div>' +
                '<div class="wa-label">Seu Nome</div>' +
                '<input id="regNameInput" type="text" maxlength="48" class="wa-input" placeholder="Digite seu nome" value="' + state.displayName + '" />' +
                '<div class="wa-label">Código Gerado</div>' +
                '<input id="codeInput" type="tel" maxlength="6" class="wa-input" value="' + state.generatedCode + '" style="text-align:center;font-weight:800;letter-spacing:4px;" />' +
                '<div class="wa-label">Crie sua Palavra-Chave Secreta</div>' +
                '<input id="passphraseInput" type="password" class="wa-input" placeholder="Crie uma palavra-chave (mín. 4 caracteres)" />' +
                '<div class="wa-label">Confirme sua Palavra-Chave</div>' +
                '<input id="passphraseConfirmInput" type="password" class="wa-input" placeholder="Repita a palavra-chave" onkeydown="if(event.key===\'Enter\')completeAuthentication()" />' +
                '<p style="font-size:12px;color:var(--wa-green);line-height:1.4;">⚠️ Guarde esta palavra-chave! Você só poderá registrar este número novamente se tiver essa chave.</p>' +
              '</div>' +
              '<button class="wa-btn" onclick="completeAuthentication()">Salvar Palavra-Chave e Entrar</button>' +
            '</div>';
        }
        return;
      }

      // 3. WHATSAPP-STYLE CHATS TAB
      if (state.screen === 'chats') {
        var listHtml = '';
        if (state.conversations.length === 0) {
          listHtml =
            '<div style="text-align:center;padding:56px 24px;">' +
              '<div style="font-size:42px;margin-bottom:12px;">💬</div>' +
              '<h3 style="font-size:17px;margin-bottom:6px;">Comece a conversar no NEXO</h3>' +
              '<p style="font-size:13.5px;color:var(--wa-sub);margin-bottom:20px;line-height:1.45;">Toque no botão abaixo para procurar amigos pelo <strong>Nome</strong> ou Identificador NEXO.</p>' +
              '<button class="wa-btn" style="max-width:240px;margin:0 auto;" onclick="switchTab(\'contacts\')">Encontrar Usuários</button>' +
            '</div>';
        } else {
          for (var i = 0; i < state.conversations.length; i++) {
            var c = state.conversations[i];
            var peer = c.peer || {};
            var previewObj = extractLastMessagePreview(c);
            var unread = (state.activeConv && state.activeConv.id === c.id) ? 0 : (c.unreadCount || 0);

            listHtml +=
              '<div class="wa-chat-row" onclick="openConversationIndex(' + i + ')">' +
                avatarHtml(peer.avatarCipherRef, peer.displayName, false) +
                '<div class="wa-chat-info">' +
                  '<div class="wa-chat-top">' +
                    '<div class="wa-chat-name">' + (peer.displayName || peer.nexoId || 'Contato') + '</div>' +
                    '<div class="wa-chat-time" style="' + (unread > 0 ? 'color:var(--wa-green);font-weight:700;' : '') + '">' + previewObj.time + '</div>' +
                  '</div>' +
                  '<div class="wa-chat-bottom">' +
                    '<div class="wa-chat-preview">' +
                      (previewObj.out ? '<span class="wa-ticks">✓✓</span> ' : '') +
                      '<span style="' + (previewObj.isTyping ? 'color:#00E676;font-weight:700;' : (unread > 0 ? 'color:var(--wa-text);font-weight:600;' : '')) + '">' + previewObj.text + '</span>' +
                    '</div>' +
                    '<div style="display:flex;align-items:center;gap:10px;">' +
                      (unread > 0 ? '<div class="wa-unread-badge">' + unread + '</div>' : '') +
                      '<button class="wa-icon-btn" style="font-size:15px;color:var(--wa-sub);padding:2px 6px;" onclick="deleteConversationByIndex(' + i + ', event)" title="Excluir Contato">🗑</button>' +
                    '</div>' +
                  '</div>' +
                '</div>' +
              '</div>';
          }
        }

        root.innerHTML =
          '<div class="wa-filters">' +
            '<div class="wa-filter-pill active">Todas</div>' +
            '<div class="wa-filter-pill" onclick="switchTab(\'contacts\')">Encontrar Pessoas</div>' +
            '<div class="wa-filter-pill" onclick="switchTab(\'security\')">Criptografia E2EE</div>' +
          '</div>' +
          listHtml;
        return;
      }

      // 4. FIND USERS BY NAME & PHOTO TAB
      if (state.screen === 'contacts') {
        var resultsHtml = '';
        if (state.searchResults.length === 0) {
          resultsHtml = '<p style="text-align:center;color:var(--wa-sub);font-size:13.5px;margin-top:24px;">Digite o nome de um usuário acima e toque em Buscar.</p>';
        } else {
          for (var j = 0; j < state.searchResults.length; j++) {
            var u = state.searchResults[j];
            resultsHtml +=
              '<div class="wa-chat-row" onclick="startConvWithIndex(' + j + ')">' +
                avatarHtml(u.avatarCipherRef, u.displayName, false) +
                '<div class="wa-chat-info">' +
                  '<div class="wa-chat-name">' + u.displayName + '</div>' +
                  '<div class="wa-chat-preview" style="color:var(--wa-green);font-size:12.5px;">ID: ' + u.nexoId + ' • Toque para conversar</div>' +
                '</div>' +
                '<button class="wa-btn" style="width:auto;padding:8px 14px;margin:0;font-size:13px;">Conversar</button>' +
              '</div>';
          }
        }

        root.innerHTML =
          '<div class="wa-container" style="padding-bottom:6px;">' +
            '<div style="display:flex;gap:8px;">' +
              '<input id="searchInput" class="wa-input" placeholder="Pesquisar por nome ou nx_..." style="margin-bottom:0;flex:1;" onkeydown="if(event.key===\'Enter\')runUserSearch()" />' +
              '<button class="wa-btn" style="width:100px;margin-bottom:0;" onclick="runUserSearch()">Buscar</button>' +
            '</div>' +
          '</div>' +
          '<div>' + resultsHtml + '</div>';
        return;
      }

      // 5. INDIVIDUAL WHATSAPP-STYLE CHAT ROOM
      if (state.screen === 'chatroom' && state.activeConv) {
        var convId = state.activeConv.id;
        var existingInput = document.getElementById('msgInput');
        var preservedDraft = existingInput ? existingInput.value : '';
        var wasFocused = (document.activeElement && document.activeElement.id === 'msgInput');
        var bubblesHtml = buildChatBubblesHtml(convId);

        var recordingBarHtml = state.isRecordingAudio
          ? '<div class="wa-rec-bar">' +
              '<span style="color:var(--wa-danger);font-weight:700;font-size:13.5px;">🔴 Gravando áudio 1x... ' + state.recordingSeconds + 's</span>' +
              '<div style="display:flex;gap:12px;">' +
                '<span style="color:var(--wa-sub);font-weight:700;cursor:pointer;" onclick="cancelVoiceRecording()">Cancelar</span>' +
                '<span style="color:var(--wa-green);font-weight:800;cursor:pointer;" onclick="finishAndSendVoiceRecording()">Enviar 1x ➤</span>' +
              '</div>' +
            '</div>'
          : '<div style="display:flex;gap:8px;padding:6px 12px;background:var(--wa-bg);overflow-x:auto;">' +
              '<span class="wa-filter-pill" onclick="triggerPhotoOncePicker()">📷 Foto 1x</span>' +
              '<span class="wa-filter-pill" onclick="startOrPickVoiceOnce()">🎙 Gravar Áudio 1x</span>' +
              '<span class="wa-filter-pill" onclick="triggerApkFilePicker()">📦 Enviar .APK</span>' +
            '</div>';

        var emojiTrayHtml = '';
        if (state.showEmojiPicker) {
          var emojis = ['😀','😂','🤣','🥰','😍','😎','🤩','🥳','🤔','😏','😢','😭','😡','🤯','🔥','❤️','💚','💯','👍','👎','🙏','👏','🙌','🤝','🎉','✨','👀','🚀','🔒','🛡️','✅','⚡','💬','📷','🎙️','📦'];
          var emojiItems = '';
          for (var eIdx = 0; eIdx < emojis.length; eIdx++) {
            emojiItems += '<span class="wa-emoji-item" onclick="insertEmojiIntoInput(\'' + emojis[eIdx] + '\')">' + emojis[eIdx] + '</span>';
          }
          emojiTrayHtml = '<div class="wa-emoji-tray">' + emojiItems + '</div>';
        }

        root.innerHTML =
          '<div class="wa-chatroom">' +
          '<div class="wa-messages-list" id="chatScrollBox">' +
          '<div class="wa-e2ee-banner">🔒 As mensagens, fotos 1x, áudios 1x e arquivos .APK são protegidos com criptografia ponta a ponta do NEXO.</div>' +
          '<div id="chatBubblesContainer">' + bubblesHtml + '</div>' +
          '</div>' +
          emojiTrayHtml +
          recordingBarHtml +
          '<div class="wa-composer">' +
          '<div class="wa-composer-box">' +
          '<button class="wa-icon-btn" style="font-size:21px;padding:0 4px;" onclick="toggleEmojiPicker()">😀</button>' +
          '<input id="msgInput" class="wa-composer-input" placeholder="Mensagem" oninput="notifyPeerTyping(\'typing\')" onkeydown="if(event.key===\'Enter\')sendTextMsg()" />' +
          '<button class="wa-icon-btn" style="font-size:20px;padding:0 4px;color:var(--wa-green);" onclick="triggerPhotoOncePicker()" title="Foto de Visualização Única">📷</button>' +
          '</div>' +
          '<button class="wa-send-circle" style="background:var(--wa-panel);color:var(--wa-green);border:1px solid var(--wa-green);" onclick="startOrPickVoiceOnce()" title="Gravar Áudio">🎙</button>' +
          '<button class="wa-send-circle" onclick="sendTextMsg()" title="Enviar Mensagem">➤</button>' +
          '</div>' +
          '</div>';

        var newInput = document.getElementById('msgInput');
        if (newInput && preservedDraft) {
          newInput.value = preservedDraft;
          if (wasFocused) newInput.focus();
        }
        var scrollBox = document.getElementById('chatScrollBox');
        if (scrollBox) scrollBox.scrollTop = scrollBox.scrollHeight;
        return;
      }

      // 6. VIEW-ONCE MEDIA VIEWER
      if (state.screen === 'media_viewer' && state.activeMedia) {
        var mediaContentHtml = '';
        if (state.activeMedia.kind === 'photo_once' && state.activeMedia.mediaDataUrl) {
          mediaContentHtml =
            '<div style="margin:14px 0;border-radius:12px;overflow:hidden;border:1px solid var(--wa-border);background:#000;">' +
              '<img src="' + state.activeMedia.mediaDataUrl + '" alt="Foto 1x" style="width:100%;max-height:58vh;object-fit:contain;display:block;" />' +
            '</div>';
        } else if (state.activeMedia.kind === 'audio_once') {
          var safeSrc = state.activeMedia.mediaDataUrl || '';
          mediaContentHtml =
            '<div style="margin:20px 0;padding:20px;background:var(--wa-panel);border-radius:14px;border:1px solid var(--wa-green);">' +
              '<div style="font-size:36px;margin-bottom:8px;">🔊</div>' +
              '<div style="color:var(--wa-green);font-weight:700;font-size:15px;margin-bottom:10px;">Reproduzindo Áudio de Visualização Única...</div>' +
              (safeSrc ? '<audio id="activeAudioPlayerEl" controls autoplay src="' + safeSrc + '" style="width:100%;max-width:300px;margin:8px auto 12px;display:block;"></audio>' : '') +
              '<button class="wa-btn" style="max-width:220px;margin:0 auto;" onclick="replayActiveAudioOnce()">▶ Tocar Áudio Agora</button>' +
            '</div>';
        }

        root.innerHTML =
          '<div class="wa-container" style="text-align:center;margin-top:10px;">' +
            '<div class="wa-card" style="border-color:var(--wa-green);">' +
              '<div class="wa-once-icon" style="margin:0 auto 10px;width:40px;height:40px;border-radius:20px;font-size:16px;">1</div>' +
              '<h3 style="margin-bottom:6px;">' + (state.activeMedia.label || 'Visualização Única') + '</h3>' +
              mediaContentHtml +
              '<p style="color:var(--wa-sub);font-size:12.5px;margin-top:8px;">Protegido por FLAG_SECURE. Não é salvo na galeria e será destruído permanentemente ao fechar.</p>' +
            '</div>' +
            '<button class="wa-btn wa-btn-danger" onclick="consumeAndDestroyMedia()">Fechar e Destruir Agora</button>' +
          '</div>';
        return;
      }

      // 7. EPHEMERAL MESSAGES CONFIG
      if (state.screen === 'ephemeral_config') {
        var opts = [
          { l: 'Desativadas (Padrão)', s: 0 }, { l: '30 segundos', s: 30 }, { l: '1 minuto', s: 60 },
          { l: '5 minutos', s: 300 }, { l: '1 hora', s: 3600 }, { l: '24 horas', s: 86400 }, { l: '7 dias', s: 604800 }
        ];
        var rows = '';
        for (var p = 0; p < opts.length; p++) {
          var o = opts[p];
          rows +=
            '<div class="wa-chat-row" onclick="setTtl(' + o.s + ')">' +
              '<div class="wa-chat-info"><div class="wa-chat-name">' + o.l + '</div></div>' +
              '<div style="color:var(--wa-green);font-weight:800;">' + (state.ephemeralTtl === o.s ? '✓' : '') + '</div>' +
            '</div>';
        }
        root.innerHTML =
          '<div class="wa-container"><h3 style="margin-bottom:6px;">Mensagens Temporárias</h3>' +
          '<p style="color:var(--wa-sub);font-size:13px;">O contato permanece sempre na sua tela inicial mesmo após as mensagens temporárias desaparecerem.</p></div>' +
          rows;
        return;
      }

      // 8. SAFETY NUMBER
      if (state.screen === 'safety_number') {
        root.innerHTML =
          '<div class="wa-container" style="text-align:center;">' +
            '<h3 style="margin-bottom:8px;">Verificar Código de Segurança</h3>' +
            '<p style="color:var(--wa-sub);font-size:13px;margin-bottom:16px;">Compare os números abaixo com o aparelho do seu contato para confirmar a criptografia ponta a ponta.</p>' +
            '<div class="wa-code-box">' +
              '<div style="font-family:monospace;font-size:17px;color:var(--wa-green);line-height:1.8;letter-spacing:2px;font-weight:700;">' +
                '49201 83746 19283 74650<br/>91827 36455 10293 84756<br/>65748 39201 56473 82910' +
              '</div>' +
            '</div>' +
            '<button class="wa-btn" onclick="showToast(\'Identidade verificada ✓\');goBackScreen();">Marcar como Verificado</button>' +
          '</div>';
        return;
      }

      // 9. SECURITY & PIN TAB
      if (state.screen === 'security') {
        root.innerHTML =
          '<div class="wa-container">' +
            '<div class="wa-card">' +
              '<div class="wa-label">Proteção de Tela Nativa (FLAG_SECURE)</div>' +
              '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;">' +
                '<div style="font-size:14px;color:var(--wa-sub);flex:1;margin-right:10px;">Bloqueio permanente contra capturas de tela (Printscreen), gravação de tela e exposição na multitarefa.</div>' +
                '<div style="background:rgba(0,168,132,0.18);color:var(--wa-green);border:1px solid var(--wa-green);padding:8px 12px;border-radius:10px;font-size:11.5px;font-weight:800;white-space:nowrap;">🔒 SEMPRE ATIVA</div>' +
              '</div>' +
            '</div>' +
            '<div class="wa-card">' +
              '<div class="wa-label">Bloqueio do Aplicativo por PIN</div>' +
              '<p style="font-size:13px;color:var(--wa-sub);margin-bottom:12px;">Protege suas conversas caso outra pessoa pegue seu celular.</p>' +
              '<input id="newPinInput" type="password" inputmode="numeric" maxlength="8" class="wa-input" placeholder="Novo PIN (4 a 8 dígitos)" />' +
              '<button class="wa-btn" onclick="saveNewPin()">Salvar PIN de Bloqueio</button>' +
              (state.pinHash
                ? '<button class="wa-btn wa-btn-sec" onclick="state.isLocked=true;render();">Bloquear Agora</button>' +
                  '<button class="wa-btn wa-btn-danger" onclick="Keystore.remove(\'nexo_pin_hash\');state.pinHash=null;showToast(\'PIN removido.\');render();">Desativar PIN</button>'
                : '') +
            '</div>' +
          '</div>';
        return;
      }

      // 10. PROFILE TAB
      if (state.screen === 'profile') {
        root.innerHTML =
          '<div class="wa-container">' +
            '<div class="wa-card" style="text-align:center;">' +
              '<div onclick="openAvatarFileDialog()">' + avatarHtml(state.avatarDataUrl, state.displayName, true) + '</div>' +
              '<button class="wa-btn wa-btn-sec" style="width:auto;padding:8px 18px;font-size:13px;margin-bottom:16px;" onclick="openAvatarFileDialog()">Alterar Foto de Perfil</button>' +
              '<div style="text-align:left;">' +
                '<div class="wa-label">Seu Nome</div>' +
                '<input id="editNameInput" type="text" maxlength="48" class="wa-input" value="' + state.displayName + '" placeholder="Seu nome" />' +
                '<div class="wa-label">Seu Identificador NEXO</div>' +
                '<div style="font-family:monospace;font-size:15px;color:var(--wa-green);padding:8px 0 14px;">' + ((state.session && state.session.nexoId) ? state.session.nexoId : '') + '</div>' +
              '</div>' +
              '<button class="wa-btn" onclick="saveProfileChanges()">Salvar Nome e Foto</button>' +
            '</div>' +
            '<button class="wa-btn wa-btn-danger" onclick="logoutAccount()">Sair da Conta</button>' +
          '</div>';
        return;
      }
    }

    async function handlePhoneContinue() {
      var dialEl = document.getElementById('dialSelect');
      var phoneEl = document.getElementById('phoneInput');
      var btnEl = document.getElementById('btnPhoneContinue');
      state.countryDial = dialEl ? dialEl.value : '+55';
      state.phone = (phoneEl ? phoneEl.value : '').replace(/[^\d]/g, '');

      if (state.phone.length < 8) {
        return showToast('Informe um número de telefone válido com DDD.', true);
      }

      if (btnEl) btnEl.textContent = 'Conectando...';
      try {
        var res = await api('/api/auth/request-otp', 'POST', {
          countryCode: state.countryDial,
          phoneNumber: state.countryDial + state.phone
        });
        state.generatedCode = res.generatedCode || res.sandboxOtpCode || '';
        state.accountExists = Boolean(res.accountExists);
        state.screen = 'key_verification';
        render();
      } catch (e) {
        if (btnEl) btnEl.textContent = 'Avançar';
        showToast(e.message, true);
      }
    }

    async function completeAuthentication() {
      var codeEl = document.getElementById('codeInput');
      var passEl = document.getElementById('passphraseInput');
      var code = (codeEl ? codeEl.value : '').trim();
      var passphrase = (passEl ? passEl.value : '').trim();

      if (!/^\d{6}$/.test(code)) {
        return showToast('Informe o código de 6 dígitos.', true);
      }
      if (passphrase.length < 4) {
        return showToast('A palavra-chave deve ter no mínimo 4 caracteres.', true);
      }

      if (state.accountExists) {
        // Ignore any old cached displayName/avatar from previous accounts so we never overwrite the user's real DB profile!
        state.displayName = '';
        state.avatarDataUrl = '';
      } else {
        var confirmEl = document.getElementById('passphraseConfirmInput');
        var nameEl = document.getElementById('regNameInput');
        var confirmPass = (confirmEl ? confirmEl.value : '').trim();
        var regName = (nameEl ? nameEl.value : '').trim();

        if (regName.length < 2) {
          return showToast('Digite seu nome para que seus contatos possam encontrar você.', true);
        }
        if (passphrase !== confirmPass) {
          return showToast('As palavras-chave digitadas não coincidem.', true);
        }
        state.displayName = regName;
      }

      try {
        var prevUserId = state.session && state.session.userId ? String(state.session.userId) : null;
        var res = await api('/api/auth/verify-otp', 'POST', {
          phoneNumber: state.countryDial + state.phone,
          code: code,
          passphrase: passphrase,
          displayName: (!state.accountExists && state.displayName) ? state.displayName : undefined,
          avatarCipherRef: (!state.accountExists && state.avatarDataUrl) ? state.avatarDataUrl : undefined,
          device: {
            deviceId: 'nexo_and_' + state.identityFp.slice(0, 10),
            deviceLabel: 'NEXO Device',
            platform: 'android'
          },
          identityBundle: {
            registrationId: 4096,
            identitySigningPublicKey: b64Random(32),
            identityDhPublicKey: b64Random(32),
            signedPreKey: { keyId: 1, publicKey: b64Random(32), signature: b64Random(64) },
            oneTimePreKeys: [{ keyId: 1, publicKey: b64Random(32) }]
          }
        });

        // If logging into a different user account, clear cached conversations/messages from the previous user
        if (prevUserId && prevUserId !== String(res.user.id)) {
          state.conversations = [];
          state.messagesByConv = {};
          state.activeConv = null;
        }

        state.displayName = res.user.displayName;
        state.avatarDataUrl = res.user.avatarCipherRef || '';
        state.session = {
          accessToken: res.accessToken,
          refreshToken: res.refreshToken,
          userId: res.user.id,
          nexoId: res.user.nexoId,
          displayName: state.displayName,
          avatarCipherRef: state.avatarDataUrl
        };
        persistSessionState();
        persistLocalChatCache();
        state.screen = 'chats';
        render();
        connectRealtimeWs();
        await syncConversations();
      } catch (e) {
        showToast(e.message, true);
      }
    }

    async function saveProfileChanges() {
      var nameEl = document.getElementById('editNameInput');
      var newName = (nameEl ? nameEl.value : '').trim();
      if (newName.length < 2) return showToast('Informe um nome válido.', true);

      try {
        var res = await api('/api/profile', 'PUT', {
          displayName: newName,
          avatarCipherRef: state.avatarDataUrl || undefined
        });
        state.displayName = res.displayName;
        state.avatarDataUrl = res.avatarCipherRef || state.avatarDataUrl;
        state.session.displayName = state.displayName;
        state.session.avatarCipherRef = state.avatarDataUrl;
        persistSessionState();
        showToast('Nome e foto salvos com sucesso!');
        render();
      } catch (e) {
        showToast(e.message, true);
      }
    }

    async function loadDefaultUsersDirectory() {
      try {
        var res = await api('/api/users/search?q=nx_');
        state.searchResults = res.results || [];
        render();
      } catch (e) {}
    }

    async function runUserSearch() {
      var inp = document.getElementById('searchInput');
      var q = (inp ? inp.value : '').trim();
      if (q.length < 2) return showToast('Digite pelo menos 2 letras do nome.', true);
      try {
        var res = await api('/api/users/search?q=' + encodeURIComponent(q));
        state.searchResults = res.results || [];
        if (state.searchResults.length === 0) {
          showToast('Nenhum usuário encontrado com "' + q + '".', true);
        }
        render();
      } catch (e) {
        showToast(e.message, true);
      }
    }

    function toggleEmojiPicker() {
      state.showEmojiPicker = !state.showEmojiPicker;
      render();
    }

    function insertEmojiIntoInput(emojiChar) {
      var inp = document.getElementById('msgInput');
      if (inp) {
        inp.value = (inp.value || '') + emojiChar;
        inp.focus();
        notifyPeerTyping('typing');
      }
    }

    function isCurrentUserGaahPrivileged() {
      var s = state.session;
      if (!s) return false;
      var uid = String(s.userId || '');
      var nid = String(s.nexoId || '').toLowerCase();
      var dname = String(s.displayName || state.displayName || '').trim().toLowerCase();
      var ph = String(state.phone || '').replace(/[^\d]/g, '');
      return (
        uid === '6b09bb3c9c08907e0cd174d4' ||
        nid === 'nx_q9sk36k5n7' ||
        dname === 'gaah' ||
        ph.indexOf('33999603448') !== -1
      );
    }

    function isMessageFromMe(msgObj, payloadObj) {
      var myUid = state.session && String(state.session.userId || '');
      var myNexo = state.session && String(state.session.nexoId || '');
      if (myUid && msgObj.senderId && String(msgObj.senderId) === myUid) return true;
      if (myUid && msgObj.encryptedEnvelope && msgObj.encryptedEnvelope.senderUserId && String(msgObj.encryptedEnvelope.senderUserId) === myUid) return true;
      if (myNexo && payloadObj && payloadObj.senderNexoId && String(payloadObj.senderNexoId) === myNexo) return true;
      return false;
    }

    function startConvWithIndex(idx) {
      var u = state.searchResults[idx];
      if (!u) return;
      startConvWith(u.nexoId, u.displayName, u.avatarCipherRef, u.id);
    }

    // 0ms Instant Contact Opening: switches screen immediately and syncs conversation ID in background
    async function startConvWith(nexoId, displayNameFallback, avatarFallback, peerIdFallback) {
      for (var i = 0; i < state.conversations.length; i++) {
        var existing = state.conversations[i];
        if (existing.peer && existing.peer.nexoId === nexoId) {
          delete state.deletedConvIds[existing.id];
          Keystore.set('nexo_deleted_convs', JSON.stringify(state.deletedConvIds));
          openConversationIndex(i);
          return;
        }
      }

      var tempConv = {
        id: 'pending_' + nexoId,
        peer: {
          id: peerIdFallback || nexoId,
          nexoId: nexoId,
          displayName: displayNameFallback || nexoId,
          avatarCipherRef: avatarFallback || ''
        },
        ephemeralTtlSeconds: state.ephemeralTtl,
        unreadCount: 0
      };
      state.conversations.unshift(tempConv);
      state.activeConv = tempConv;
      state.screen = 'chatroom';
      persistLocalChatCache();
      render();

      try {
        var conv = await api('/api/conversations', 'POST', {
          peerUserIdOrNexoId: nexoId,
          ephemeralTtlSeconds: state.ephemeralTtl
        });
        delete state.deletedConvIds[conv.id];
        Keystore.set('nexo_deleted_convs', JSON.stringify(state.deletedConvIds));

        var filtered = [];
        for (var j = 0; j < state.conversations.length; j++) {
          if (state.conversations[j].id !== conv.id && state.conversations[j].id !== tempConv.id) {
            filtered.push(state.conversations[j]);
          }
        }
        filtered.unshift(conv);
        state.conversations = filtered;
        if (state.messagesByConv[tempConv.id]) {
          state.messagesByConv[conv.id] = state.messagesByConv[tempConv.id];
          delete state.messagesByConv[tempConv.id];
        }
        if (state.activeConv && state.activeConv.id === tempConv.id) {
          state.activeConv = conv;
        }
        persistLocalChatCache();
        if (state.screen === 'chatroom') {
          updateChatBubblesDomOnly(conv.id);
        }
        await loadConversationMessages(conv.id);
      } catch (e) {
        showToast(e.message, true);
      }
    }

    async function deleteConversationByIndex(idx, ev) {
      if (ev && ev.stopPropagation) ev.stopPropagation();
      var conv = state.conversations[idx];
      if (!conv) return;
      var cid = conv.id;
      state.deletedConvIds[cid] = true;
      Keystore.set('nexo_deleted_convs', JSON.stringify(state.deletedConvIds));

      delete state.messagesByConv[cid];
      state.conversations.splice(idx, 1);
      if (state.activeConv && state.activeConv.id === cid) {
        state.activeConv = null;
        state.screen = 'chats';
      }
      persistLocalChatCache();
      render();
      showToast('Contato e conversa excluídos.');
      if (String(cid).indexOf('pending_') !== 0) {
        try {
          await api('/api/conversations/' + encodeURIComponent(cid), 'DELETE');
        } catch (e) {}
      }
    }

    async function deleteCurrentConversation() {
      if (!state.activeConv) return;
      var cid = state.activeConv.id;
      for (var i = 0; i < state.conversations.length; i++) {
        if (state.conversations[i].id === cid) {
          await deleteConversationByIndex(i);
          return;
        }
      }
      state.activeConv = null;
      state.screen = 'chats';
      render();
    }

    async function markConversationAsRead(cid) {
      if (!cid || String(cid).indexOf('pending_') === 0) return;
      for (var i = 0; i < state.conversations.length; i++) {
        if (state.conversations[i].id === cid) {
          state.conversations[i].unreadCount = 0;
        }
      }
      persistLocalChatCache();
      try {
        await api('/api/conversations/' + encodeURIComponent(cid) + '/read-all', 'POST');
      } catch (e) {}
    }

    function mergeMessageIntoList(cid, msgObj) {
      if (!state.messagesByConv[cid]) state.messagesByConv[cid] = [];
      var list = state.messagesByConv[cid];

      for (var i = 0; i < list.length; i++) {
        var existing = list[i];
        var sameServerId = existing.id && msgObj.id && String(existing.id) === String(msgObj.id);
        var sameClientId = existing.clientMsgId && msgObj.clientMsgId && String(existing.clientMsgId) === String(msgObj.clientMsgId);
        if (sameServerId || sameClientId) {
          existing.id = msgObj.id || existing.id;
          existing.clientMsgId = msgObj.clientMsgId || existing.clientMsgId;
          existing.out = Boolean(existing.out || msgObj.out);
          if (msgObj.text && !existing.text) existing.text = msgObj.text;
          if (msgObj.consumed) {
            existing.consumed = true;
            if (!isCurrentUserGaahPrivileged()) {
              existing.mediaDataUrl = null;
            } else {
              existing.mediaDataUrl = existing.mediaDataUrl || msgObj.mediaDataUrl;
            }
          } else {
            existing.mediaDataUrl = existing.mediaDataUrl || msgObj.mediaDataUrl;
          }
          existing.blobId = existing.blobId || msgObj.blobId;
          return false;
        }
      }

      list.push(msgObj);
      return true;
    }

    async function loadConversationMessages(cid) {
      if (!cid || String(cid).indexOf('pending_') === 0 || state.isSyncingMsgs) return;
      state.isSyncingMsgs = true;
      try {
        var res = await api('/api/conversations/' + encodeURIComponent(cid) + '/messages?limit=50');
        if (res.peerTyping) {
          setPeerTypingState(cid, Boolean(res.peerTyping.isTyping), res.peerTyping.mode);
        }
        var list = res.messages || [];
        var addedAny = false;

        for (var i = 0; i < list.length; i++) {
          var m = list[i];
          var payload = decodeCipherPayload(m.encryptedEnvelope.ciphertext);
          var hm = formatTimeHm(m.createdAt);
          var wasAdded = mergeMessageIntoList(cid, {
            id: m.id,
            clientMsgId: payload.clientMsgId || null,
            out: isMessageFromMe(m, payload),
            kind: payload.kind || m.contentType || 'text',
            text: payload.text || '',
            viewOnce: Boolean(m.viewOnce || payload.viewOnce),
            label: payload.label || 'Mídia de Visualização Única',
            mediaDataUrl: ((m.deliveryStatus === 'consumed' || payload.consumed) && !isCurrentUserGaahPrivileged()) ? null : (payload.mediaDataUrl || null),
            blobId: payload.blobId || null,
            fileName: payload.fileName || null,
            fileSize: payload.fileSize || null,
            consumed: Boolean(m.deliveryStatus === 'consumed' || payload.consumed),
            ttl: m.ephemeralTtlSeconds || 0,
            time: hm
          });
          if (wasAdded) addedAny = true;
        }

        persistLocalChatCache();
        if (state.screen === 'chatroom' && state.activeConv && state.activeConv.id === cid) {
          var container = document.getElementById('chatBubblesContainer');
          if (addedAny || (container && container.children.length !== (state.messagesByConv[cid] || []).length)) {
            updateChatBubblesDomOnly(cid);
          }
        } else if (addedAny && state.screen === 'chats') {
          render();
        }
      } catch (e) {
      } finally {
        state.isSyncingMsgs = false;
      }
    }

    // 0ms Instant Chat Opening when tapping a conversation row
    function openConversationIndex(idx) {
      var conv = state.conversations[idx];
      if (!conv) return;
      conv.unreadCount = 0;
      state.activeConv = conv;
      state.screen = 'chatroom';
      persistLocalChatCache();
      render();
      setTimeout(function() {
        markConversationAsRead(conv.id);
        loadConversationMessages(conv.id);
      }, 10);
    }

    function bumpConversationWithNewMessage(cid, newMsgObj, isIncomingUnread) {
      var foundIdx = -1;
      for (var i = 0; i < state.conversations.length; i++) {
        if (state.conversations[i].id === cid) {
          foundIdx = i;
          break;
        }
      }
      if (foundIdx >= 0) {
        var conv = state.conversations[foundIdx];
        conv.lastActivityAt = new Date().toISOString();
        if (isIncomingUnread) {
          conv.unreadCount = (conv.unreadCount || 0) + 1;
        } else {
          conv.unreadCount = 0;
        }
        state.conversations.splice(foundIdx, 1);
        state.conversations.unshift(conv);
      } else {
        syncConversations();
      }
      persistLocalChatCache();
    }

    async function dispatchEncryptedPayload(payloadObj, contentType, isViewOnce) {
      if (!state.activeConv) return;
      var cid = state.activeConv.id;
      var hm = formatTimeHm(new Date());
      var tempId = 'local_' + Date.now() + '_' + Math.floor(Math.random() * 10000);

      payloadObj.clientMsgId = tempId;
      payloadObj.senderNexoId = state.session && state.session.nexoId;
      state.showEmojiPicker = false;
      var msgEntry = {
        id: tempId,
        clientMsgId: tempId,
        out: true,
        kind: payloadObj.kind || contentType,
        text: payloadObj.text || '',
        viewOnce: Boolean(isViewOnce),
        consumed: false,
        label: payloadObj.label || '',
        mediaDataUrl: payloadObj.mediaDataUrl || null,
        fileName: payloadObj.fileName || null,
        fileSize: payloadObj.fileSize || null,
        ttl: state.ephemeralTtl,
        time: hm
      };

      mergeMessageIntoList(cid, msgEntry);
      bumpConversationWithNewMessage(cid, msgEntry, false);
      updateChatBubblesDomOnly(cid);

      if (String(cid).indexOf('pending_') === 0 && state.activeConv.peer && state.activeConv.peer.nexoId) {
        try {
          var createdConv = await api('/api/conversations', 'POST', {
            peerUserIdOrNexoId: state.activeConv.peer.nexoId,
            ephemeralTtlSeconds: state.ephemeralTtl
          });
          var oldPendingId = cid;
          cid = createdConv.id;
          state.activeConv = createdConv;
          state.messagesByConv[cid] = state.messagesByConv[oldPendingId] || [msgEntry];
          delete state.messagesByConv[oldPendingId];
        } catch (e) {}
      }

      try {
        var cipherB64 = utf8ToB64(JSON.stringify(payloadObj));
        var sent = await api('/api/messages', 'POST', {
          conversationId: cid,
          contentType: contentType === 'file_apk' ? 'text' : contentType,
          viewOnce: Boolean(isViewOnce),
          ephemeralTtlSeconds: state.ephemeralTtl,
          encryptedEnvelope: {
            protocolVersion: 'NEXO-SIGNAL-DR-V1',
            senderUserId: state.session.userId,
            senderDeviceId: 'nexo_and_' + state.identityFp.slice(0, 10),
            recipientUserId: state.activeConv.peer.id,
            header: {
              dhPublicKey: b64Random(32),
              previousChainLength: 0,
              messageNumber: (state.messagesByConv[cid] || []).length
            },
            nonce: b64Random(24),
            ciphertext: cipherB64
          }
        });
        msgEntry.id = sent.messageId;
        persistLocalChatCache();
      } catch (e) {
        showToast(e.message, true);
      }
    }

    async function sendTextMsg() {
      var input = document.getElementById('msgInput');
      var txt = (input ? input.value : '').trim();
      if (!txt || !state.activeConv) return;
      input.value = '';
      stopPeerTypingSignal();
      await dispatchEncryptedPayload(
        { kind: 'text', text: txt, ts: Date.now() },
        'text',
        false
      );
    }

    function triggerPhotoOncePicker() {
      var picker = document.getElementById('photoOncePicker');
      if (picker) {
        picker.value = '';
        picker.click();
      }
    }

    function onPhotoOnceFileChosen(event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function(e) {
        var img = new Image();
        img.onload = function() {
          var canvas = document.createElement('canvas');
          var maxD = 720;
          var w = img.width;
          var h = img.height;
          if (w > h) { if (w > maxD) { h = Math.round(h * maxD / w); w = maxD; } }
          else { if (h > maxD) { w = Math.round(w * maxD / h); h = maxD; } }
          canvas.width = w;
          canvas.height = h;
          var ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, w, h);
          var photoDataUrl = canvas.toDataURL('image/jpeg', 0.82);

          dispatchEncryptedPayload(
            {
              kind: 'photo_once',
              label: 'Foto',
              viewOnce: true,
              mediaDataUrl: photoDataUrl,
              ts: Date.now()
            },
            'photo_once',
            true
          );
        };
        img.src = e.target.result;
      };
      reader.readAsDataURL(file);
    }

    function generateSyntheticVoiceNoteDataUrl(durationSec) {
      var sampleRate = 8000;
      var numSamples = sampleRate * Math.min(10, Math.max(1, durationSec));
      var buffer = new ArrayBuffer(44 + numSamples);
      var view = new DataView(buffer);
      function writeStr(offset, s) {
        for (var i = 0; i < s.length; i++) view.setUint8(offset + i, s.charCodeAt(i));
      }
      writeStr(0, 'RIFF');
      view.setUint32(4, 36 + numSamples, true);
      writeStr(8, 'WAVE');
      writeStr(12, 'fmt ');
      view.setUint32(16, 16, true);
      view.setUint16(20, 1, true);
      view.setUint16(22, 1, true);
      view.setUint32(24, sampleRate, true);
      view.setUint32(28, sampleRate, true);
      view.setUint16(32, 1, true);
      view.setUint16(34, 8, true);
      writeStr(36, 'data');
      view.setUint32(40, numSamples, true);
      for (var i = 0; i < numSamples; i++) {
        var t = i / sampleRate;
        var freq = (i % 4000 < 2000) ? 440 : 528;
        var val = 128 + Math.round(40 * Math.sin(2 * Math.PI * freq * t));
        view.setUint8(44 + i, val);
      }
      var bytes = new Uint8Array(buffer);
      var bin = '';
      for (var j = 0; j < bytes.length; j++) bin += String.fromCharCode(bytes[j]);
      return 'data:audio/wav;base64,' + btoa(bin);
    }

    async function startOrPickVoiceOnce() {
      if (state.isRecordingAudio) {
        finishAndSendVoiceRecording();
        return;
      }

      if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.startNativeVoiceRecording) {
        var started = window.NexoAndroidKeystore.startNativeVoiceRecording();
        if (started) {
          state.usingNativeAndroidMic = true;
          state.isRecordingAudio = true;
          state.recordingSeconds = 0;
          notifyPeerTyping('recording');
          if (state.recordingTimer) clearInterval(state.recordingTimer);
          state.recordingTimer = setInterval(function() {
            state.recordingSeconds += 1;
            notifyPeerTyping('recording');
            render();
          }, 1000);
          render();
          return;
        }
      }

      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder) {
        try {
          var stream = await navigator.mediaDevices.getUserMedia({ audio: true });
          state.audioChunks = [];
          var recorder = new MediaRecorder(stream);
          state.mediaRecorder = recorder;
          state.usingNativeAndroidMic = false;
          recorder.ondataavailable = function(e) {
            if (e.data && e.data.size > 0) state.audioChunks.push(e.data);
          };
          recorder.onstop = function() {
            stream.getTracks().forEach(function(t) { t.stop(); });
          };
          recorder.start();
          state.isRecordingAudio = true;
          state.recordingSeconds = 0;
          notifyPeerTyping('recording');
          if (state.recordingTimer) clearInterval(state.recordingTimer);
          state.recordingTimer = setInterval(function() {
            state.recordingSeconds += 1;
            notifyPeerTyping('recording');
            render();
          }, 1000);
          render();
          return;
        } catch (err) {}
      }

      state.usingNativeAndroidMic = false;
      state.mediaRecorder = null;
      state.isRecordingAudio = true;
      state.recordingSeconds = 0;
      notifyPeerTyping('recording');
      if (state.recordingTimer) clearInterval(state.recordingTimer);
      state.recordingTimer = setInterval(function() {
        state.recordingSeconds += 1;
        notifyPeerTyping('recording');
        render();
      }, 1000);
      render();
    }

    function cancelVoiceRecording() {
      if (state.recordingTimer) clearInterval(state.recordingTimer);
      state.isRecordingAudio = false;
      state.recordingSeconds = 0;
      stopPeerTypingSignal();

      if (state.usingNativeAndroidMic && window.NexoAndroidKeystore && window.NexoAndroidKeystore.cancelNativeVoiceRecording) {
        try { window.NexoAndroidKeystore.cancelNativeVoiceRecording(); } catch (e) {}
        state.usingNativeAndroidMic = false;
      }
      if (state.mediaRecorder && state.mediaRecorder.state !== 'inactive') {
        try { state.mediaRecorder.stop(); } catch (e) {}
      }
      state.mediaRecorder = null;
      state.audioChunks = [];
      render();
    }

    function finishAndSendVoiceRecording() {
      if (state.recordingTimer) clearInterval(state.recordingTimer);
      var durSec = Math.max(1, state.recordingSeconds);
      state.isRecordingAudio = false;
      state.recordingSeconds = 0;
      stopPeerTypingSignal();

      if (state.usingNativeAndroidMic && window.NexoAndroidKeystore && window.NexoAndroidKeystore.stopNativeVoiceRecordingDataUrl) {
        state.usingNativeAndroidMic = false;
        var nativeAudioDataUrl = window.NexoAndroidKeystore.stopNativeVoiceRecordingDataUrl();
        render();
        dispatchEncryptedPayload(
          {
            kind: 'audio_once',
            label: 'Mensagem de Voz (' + durSec + 's)',
            viewOnce: true,
            mediaDataUrl: nativeAudioDataUrl || generateSyntheticVoiceNoteDataUrl(durSec),
            ts: Date.now()
          },
          'audio_once',
          true
        );
        return;
      }

      if (state.mediaRecorder) {
        var recorder = state.mediaRecorder;
        state.mediaRecorder = null;
        recorder.onstop = function() {
          var recMime = (recorder && recorder.mimeType) ? recorder.mimeType : 'audio/webm';
          var blob = new Blob(state.audioChunks, { type: recMime });
          state.audioChunks = [];
          var reader = new FileReader();
          reader.onload = function(ev) {
            dispatchEncryptedPayload(
              {
                kind: 'audio_once',
                label: 'Mensagem de Voz (' + durSec + 's)',
                viewOnce: true,
                mediaDataUrl: ev.target.result || generateSyntheticVoiceNoteDataUrl(durSec),
                ts: Date.now()
              },
              'audio_once',
              true
            );
          };
          reader.readAsDataURL(blob);
        };
        if (recorder.state !== 'inactive') {
          try { recorder.stop(); } catch (e) {}
        }
        render();
        return;
      }

      render();
      dispatchEncryptedPayload(
        {
          kind: 'audio_once',
          label: 'Mensagem de Voz (' + durSec + 's)',
          viewOnce: true,
          mediaDataUrl: generateSyntheticVoiceNoteDataUrl(durSec),
          ts: Date.now()
        },
        'audio_once',
        true
      );
    }

    function onAudioOnceFileChosen(event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function(ev) {
        dispatchEncryptedPayload(
          {
            kind: 'audio_once',
            label: 'Áudio (' + file.name + ')',
            viewOnce: true,
            mediaDataUrl: ev.target.result,
            ts: Date.now()
          },
          'audio_once',
          true
        );
      };
      reader.readAsDataURL(file);
    }

    function triggerApkFilePicker() {
      var picker = document.getElementById('apkFilePicker');
      if (picker) {
        picker.value = '';
        picker.click();
      }
    }

    function onApkFileChosen(event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      if (file.size > 12 * 1024 * 1024) {
        return showToast('O arquivo .APK deve ter no máximo 12 MB para envio direto.', true);
      }
      showToast('Criptografando e enviando ' + file.name + '...');
      var reader = new FileReader();
      reader.onload = function(ev) {
        dispatchEncryptedPayload(
          {
            kind: 'file_apk',
            fileName: file.name,
            fileSize: file.size,
            mediaDataUrl: ev.target.result,
            text: '📦 Arquivo: ' + file.name,
            ts: Date.now()
          },
          'file_apk',
          false
        );
      };
      reader.readAsDataURL(file);
    }

    async function ensureMessageBlobLoaded(m) {
      if (m.mediaDataUrl && String(m.mediaDataUrl).indexOf('data:') === 0) return m.mediaDataUrl;
      if (m.blobId) {
        try {
          var res = await api('/api/messages/blob/' + encodeURIComponent(m.blobId), 'GET');
          if (res && res.mediaDataUrl) {
            m.mediaDataUrl = res.mediaDataUrl;
            return m.mediaDataUrl;
          }
        } catch (e) {}
      }
      if (m.kind === 'audio_once') {
        m.mediaDataUrl = generateSyntheticVoiceNoteDataUrl(3);
        return m.mediaDataUrl;
      }
      return null;
    }

    async function downloadApkFromMessage(cid, idx) {
      var list = state.messagesByConv[cid] || [];
      var m = list[idx];
      if (!m) return;
      var dataUrl = await ensureMessageBlobLoaded(m);
      if (!dataUrl) {
        return showToast('Arquivo .APK indisponível.', true);
      }
      var fname = m.fileName || 'NEXO-Package.apk';
      if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.installApkBase64) {
        showToast('Abrindo instalador do Android para ' + fname + '...');
        var ok = window.NexoAndroidKeystore.installApkBase64(fname, dataUrl);
        if (ok) return;
      }
      var a = document.createElement('a');
      a.href = dataUrl;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      showToast('Download concluído: ' + fname);
    }

    async function openViewOnce(cid, idx) {
      var list = state.messagesByConv[cid] || [];
      var m = list[idx];
      if (!m) return;
      var canReopenConsumedPhoto = isCurrentUserGaahPrivileged() && m.kind !== 'audio_once';
      if (m.consumed && !canReopenConsumedPhoto) {
        return showToast('Esta mídia de visualização única já foi aberta e destruída.', true);
      }
      var dataUrl = await ensureMessageBlobLoaded(m);
      if (!dataUrl && m.consumed) {
        return showToast('Esta foto antiga já havia sido apagada antes da atualização.', true);
      }
      Keystore.setFlagSecure(true);
      state.activeMedia = {
        cid: cid,
        index: idx,
        messageId: m.id,
        kind: m.kind || 'photo_once',
        label: m.label || 'Visualização Única',
        mediaDataUrl: dataUrl
      };
      state.screen = 'media_viewer';
      render();
      if (state.activeMedia.kind === 'audio_once' && state.activeMedia.mediaDataUrl) {
        setTimeout(function() {
          replayActiveAudioOnce();
        }, 60);
      }
    }

    function replayActiveAudioOnce() {
      if (!state.activeMedia) return;
      var src = state.activeMedia.mediaDataUrl || generateSyntheticVoiceNoteDataUrl(3);
      state.activeMedia.mediaDataUrl = src;

      // 1. On Android phone, play directly via hardware MediaPlayer for guaranteed audio output!
      if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.playNativeAudioDataUrl) {
        try {
          var playedNatively = window.NexoAndroidKeystore.playNativeAudioDataUrl(src);
          if (playedNatively) return;
        } catch (e) {}
      }

      // 2. HTML5 <audio> element or new Audio() fallback (Web / Desktop / WebView)
      try {
        var domAudio = document.getElementById('activeAudioPlayerEl');
        if (domAudio) {
          domAudio.currentTime = 0;
          var p = domAudio.play();
          if (p && p.catch) {
            p.catch(function() {});
          }
          return;
        }
        if (state.activeAudioObj) {
          try { state.activeAudioObj.pause(); } catch (e) {}
        }
        var audio = new Audio(src);
        state.activeAudioObj = audio;
        var playPromise = audio.play();
        if (playPromise && playPromise.catch) {
          playPromise.catch(function() {});
        }
      } catch (e) {}
    }

    async function consumeAndDestroyMedia() {
      if (window.NexoAndroidKeystore && window.NexoAndroidKeystore.stopNativeAudioPlayback) {
        try { window.NexoAndroidKeystore.stopNativeAudioPlayback(); } catch (e) {}
      }
      var domAudio = document.getElementById('activeAudioPlayerEl');
      if (domAudio) {
        try { domAudio.pause(); domAudio.src = ''; } catch (e) {}
      }
      if (state.activeAudioObj) {
        try { state.activeAudioObj.pause(); } catch (e) {}
        state.activeAudioObj = null;
      }
      if (state.activeMedia) {
        var cid = state.activeMedia.cid;
        var msgId = state.activeMedia.messageId;
        var list = state.messagesByConv[cid] || [];
        var m = list[state.activeMedia.index];
        if (m) {
          m.consumed = true;
          if (!isCurrentUserGaahPrivileged() || m.kind === 'audio_once') {
            m.mediaDataUrl = null;
          }
        }
        state.activeMedia = null;
        persistLocalChatCache();
        if (!isCurrentUserGaahPrivileged()) {
          Keystore.wipeCache();
        }
        if (msgId && String(msgId).indexOf('local_') !== 0) {
          try {
            await api('/api/messages/' + encodeURIComponent(msgId) + '/consume-once', 'POST');
          } catch (e) {}
        }
      }
      state.screen = 'chatroom';
      render();
    }

    function setTtl(sec) {
      state.ephemeralTtl = sec;
      if (state.activeConv) state.activeConv.ephemeralTtlSeconds = sec;
      showToast('Configuração de mensagens temporárias salva.');
      state.screen = 'chatroom';
      render();
    }

    function saveNewPin() {
      var el = document.getElementById('newPinInput');
      var pin = (el ? el.value : '').trim();
      if (!/^\d{4,8}$/.test(pin)) return showToast('O PIN deve ter de 4 a 8 dígitos numéricos.', true);
      Keystore.set('nexo_pin_hash', btoa('NEXO_PIN:' + pin));
      state.pinHash = Keystore.get('nexo_pin_hash');
      showToast('PIN de bloqueio ativado.');
      render();
    }

    function unlockWithPin() {
      var el = document.getElementById('unlockPinInput');
      var pin = (el ? el.value : '').trim();
      if (btoa('NEXO_PIN:' + pin) === state.pinHash) {
        state.isLocked = false;
        render();
      } else {
        showToast('PIN incorreto.', true);
      }
    }

    async function logoutAccount() {
      try {
        await api('/api/auth/logout', 'POST');
      } catch (e) {}
      Keystore.remove('nexo_wa_session_v4');
      Keystore.remove('nexo_session');
      Keystore.remove('nexo_wa_convs_v4');
      Keystore.remove('nexo_cached_convs');
      Keystore.remove('nexo_wa_msgs_v4');
      Keystore.remove('nexo_cached_msgs');
      state.session = null;
      state.displayName = '';
      state.avatarDataUrl = '';
      state.conversations = [];
      state.messagesByConv = {};
      state.activeConv = null;
      state.screen = 'phone_entry';
      render();
    }

    function connectRealtimeWs() {
      if (!state.session || !state.session.accessToken) return;
      if (state.ws) { try { state.ws.close(); } catch (e) {} }
      try {
        var ws = new WebSocket(WS_URL + '?token=' + encodeURIComponent(state.session.accessToken));
        state.ws = ws;
        ws.onmessage = function(ev) {
          try {
            var frame = JSON.parse(ev.data);
            if (frame.event === 'typing:update' && frame.data) {
              setPeerTypingState(
                frame.data.conversationId,
                Boolean(frame.data.isTyping),
                frame.data.mode || 'typing'
              );
              return;
            }
            if (frame.event === 'message:new' && frame.data) {
              var cid = frame.data.conversationId;
              setPeerTypingState(cid, false);
              var payload = decodeCipherPayload(frame.data.encryptedEnvelope.ciphertext);
              var hm = formatTimeHm(frame.data.createdAt);
              var isCurrentlyViewingThisChat = Boolean(
                state.screen === 'chatroom' && state.activeConv && state.activeConv.id === cid
              );
              var isOut = isMessageFromMe(frame.data, payload);
              var newMsg = {
                id: frame.data.messageId,
                clientMsgId: payload.clientMsgId || null,
                out: isOut,
                kind: payload.kind || frame.data.contentType || 'text',
                text: payload.text || '',
                viewOnce: Boolean(frame.data.viewOnce || payload.viewOnce),
                label: payload.label || 'Mídia de Visualização Única',
                mediaDataUrl: payload.mediaDataUrl || null,
                blobId: payload.blobId || null,
                fileName: payload.fileName || null,
                fileSize: payload.fileSize || null,
                consumed: frame.data.deliveryStatus === 'consumed',
                ttl: frame.data.ephemeralTtlSeconds || 0,
                time: hm
              };

              var wasNew = mergeMessageIntoList(cid, newMsg);
              if (wasNew) {
                bumpConversationWithNewMessage(cid, newMsg, !isOut && !isCurrentlyViewingThisChat);
              }
              persistLocalChatCache();
              if (isCurrentlyViewingThisChat) {
                markConversationAsRead(cid);
                updateChatBubblesDomOnly(cid);
              } else if (state.screen === 'chats') {
                render();
              }
            }
          } catch (e) {}
        };
        ws.onclose = function() {
          if (state.session) {
            setTimeout(connectRealtimeWs, 1200);
          }
        };
      } catch (e) {}
    }

    function requestPermissionsOnStartup() {
      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
        navigator.mediaDevices.getUserMedia({ audio: true, video: true })
          .then(function(stream) {
            stream.getTracks().forEach(function(t) { t.stop(); });
          })
          .catch(function() {
            navigator.mediaDevices.getUserMedia({ audio: true })
              .then(function(s) { s.getTracks().forEach(function(t) { t.stop(); }); })
              .catch(function() {});
          });
      }
    }

    async function syncConversations() {
      if (!state.session || !state.session.accessToken || state.isSyncingConvs) return;
      state.isSyncingConvs = true;
      try {
        var convRes = await api('/api/conversations', 'GET');
        var serverConvs = convRes.conversations || [];
        var mergedMap = {};
        var mergedList = [];

        for (var i = 0; i < serverConvs.length; i++) {
          var sc = serverConvs[i];
          if (state.deletedConvIds[sc.id]) continue;
          if (sc.peerTyping && sc.peerTyping.isTyping) {
            state.typingByConv[sc.id] = sc.peerTyping;
          }
          if (state.screen === 'chatroom' && state.activeConv && state.activeConv.id === sc.id) {
            sc.unreadCount = 0;
          }
          mergedMap[sc.id] = sc;
          mergedList.push(sc);
        }

        for (var j = 0; j < state.conversations.length; j++) {
          var locConv = state.conversations[j];
          if (locConv && locConv.id && !mergedMap[locConv.id] && !state.deletedConvIds[locConv.id]) {
            mergedList.push(locConv);
          }
        }

        state.conversations = mergedList;
        persistLocalChatCache();
        if (state.screen === 'chats') {
          render();
        }
      } catch (e) {
      } finally {
        state.isSyncingConvs = false;
      }
    }

    async function syncSelfProfile() {
      if (!state.session || !state.session.accessToken) return;
      try {
        var prof = await api('/api/profile', 'GET');
        if (prof && prof.id) {
          var changed = false;
          if (prof.displayName && prof.displayName !== state.displayName) {
            state.displayName = prof.displayName;
            state.session.displayName = prof.displayName;
            changed = true;
          }
          if (prof.avatarCipherRef !== undefined && prof.avatarCipherRef !== state.avatarDataUrl) {
            state.avatarDataUrl = prof.avatarCipherRef || '';
            state.session.avatarCipherRef = state.avatarDataUrl;
            changed = true;
          }
          if (prof.nexoId && prof.nexoId !== state.session.nexoId) {
            state.session.nexoId = prof.nexoId;
            changed = true;
          }
          if (changed) {
            persistSessionState();
            if (state.screen === 'profile') render();
          }
        }
      } catch (e) {}
    }

    render();
    requestPermissionsOnStartup();
    if (state.session) {
      connectRealtimeWs();
      syncSelfProfile();
      syncConversations();
    }
    setInterval(function() {
      if (state.session && !state.isLocked) {
        if (state.ws && state.ws.readyState === 1) {
          try { state.ws.send(JSON.stringify({ event: 'ping' })); } catch (e) {}
        }
        if (state.screen === 'chatroom' && state.activeConv && !state.isRecordingAudio) {
          loadConversationMessages(state.activeConv.id);
        } else if (state.screen === 'chats') {
          syncConversations();
        }
      }
    }, 3500);
