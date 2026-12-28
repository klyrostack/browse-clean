/**
 * BrowseClean - Core Content Engine (Production Grade)
 * Ultra-fast, zero-overhead DOM declutter, consent automation,
 * anti-paywall unblurring, selection unlocker, URL sanitizer, and element zapper.
 * Injected at document_start in all frames.
 */

(function () {
  'use strict';

  // Prevent duplicate execution within the same execution context
  if (window.__browseclean_engine_active) return;
  window.__browseclean_engine_active = true;

  // Snapshot pristine native DOM and prototype methods for anti-tamper resilience
  const _nativeQuerySelector = Document.prototype.querySelector;
  const _nativeQuerySelectorAll = Document.prototype.querySelectorAll;
  const _nativeAddEventListener = EventTarget.prototype.addEventListener;
  const _nativeRemove = Element.prototype.remove;
  const _nativeSetAttribute = Element.prototype.setAttribute;

  const currentHostname = (window.location && window.location.hostname) ? window.location.hostname.toLowerCase() : '';
  let isCleanActive = true;
  let blockedCount = 0;
  let isZapperActive = false;

  // Pre-Paint Execution & Performance Instrumentation (Zero-FOUC)
  const prepaintMetrics = {
    startTime: (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now(),
    prepaintDurationMs: 0,
    nodesSuppressedPrepaint: 0,
    foucProtected: true
  };

  // Configuration schema
  let config = {
    blockCookies: true,
    blockNewsletters: true,
    blockChats: true,
    restoreScroll: true,
    stopAutoplay: true,
    blockNotifications: true,
    blockSurveys: true,
    unblurContent: true,
    unlockCopy: true,
    cleanUrls: true,
    blockAntiAdblock: true,
    blockLoginWalls: true,
    reclaimViewport: true,
    blockSessionSpies: true,
    auditLogging: true,
    antiTamperDlp: true,
    blockWebRtcLeak: true,
    blockPhishingSpoofs: true,
    clipboardDlp: true,
    uploadPasteDlp: true,
    dlpEnforcementMode: 'block',
    dlpCustomPatterns: [],
    blockRiskyDownloads: false,
    riskyDownloadExtensions: [],
    antiClickjacking: false,
    linkSafetyShield: true,
    antiFingerprintShield: false,
    sensorLockdownShield: false,
    strictLockdownMode: false,
    whitelistedDomains: [],
    customSelectors: []
  };

  // Multilingual button reject dictionary
  const REJECT_PHRASES = [
    // English
    'no, thank you',
    'no thank you',
    'reject all',
    'reject',
    'decline all',
    'decline',
    'deny all',
    'deny',
    'refuse all',
    'refuse',
    'necessary only',
    'only necessary',
    'essential only',
    'only essential',
    'use necessary cookies only',
    'reject non-essential',
    'continue without accepting',
    'do not accept',
    'disagree',
    // French
    'tout refuser',
    'refuser tout',
    'continuer sans accepter',
    'uniquement nécessaires',
    'refuser',
    // German
    'alle ablehnen',
    'ablehnen',
    'nur essenzielle',
    'nur notwendige',
    'nicht zustimmen',
    // Spanish
    'rechazar todo',
    'rechazar',
    'solo necesarias',
    'no acepto',
    // Italian
    'rifiuta tutto',
    'rifiuta',
    'solo necessari',
    // Dutch / Portuguese
    'alles weigeren',
    'weigeren',
    'rejeitar todos',
    'rejeitar'
  ];

  // Common tracking query parameters to sanitize
  const TRACKING_PARAMS = [
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'fbclid', 'gclid', 'msclkid', 'mc_eid', 'si', 'ref', 'ref_', 'tracking_id',
    'igshid', 'share_id', '_hsenc', '_hsmi', 'mkt_tok'
  ];

  // Specific CMP root and container selectors
  const CMP_CONTAINERS = [
    'div[id^="sp_message_container"]',
    'div[id*="sp_message_container"]',
    'iframe[id^="sp_message_iframe"]',
    'iframe[id*="sp_message_iframe"]',
    'iframe[src*="sourcepoint"]',
    '.sp_veil',
    'div[class*="sp_veil"]',
    '#onetrust-consent-sdk',
    '#onetrust-banner-sdk',
    '.onetrust-pc-dark-filter',
    '#CybotCookiebotDialog',
    '#CybotCookiebotDialogBodyUnderlay',
    '#CookiebotWidget',
    '#didomi-host',
    '.didomi-popup-container',
    '.didomi-popup-backdrop',
    '#usercentrics-root',
    'div[data-testid="uc-overlay"]',
    '#qc-cmp2-container',
    '.fc-ab-root',
    '.fc-consent-root',
    '.fc-dialog-overlay',
    '.truste_box_overlay',
    '.truste_overlay',
    '.cky-consent-container',
    '.cky-overlay',
    '#cookie-notice',
    '#cookie-banner',
    '#cookiebanner',
    '#cookieConsent',
    '.cc-banner',
    '.cc-window'
  ];

  // Live Chat Selectors
  const CHAT_CONTAINERS = [
    '#intercom-container',
    '#intercom-frame',
    '.intercom-lightweight-app',
    '#drift-widget',
    '#drift-frame-controller',
    '#launcher',
    '#webWidget',
    'iframe[id="webWidget"]',
    '.crisp-client',
    '#tawk-bubble-container',
    '#tawk-chat-frame',
    '#hubspot-messages-iframe-container',
    '#chat-widget-container',
    '#freshworks-container',
    '#fc_frame',
    '.zohosalesiq',
    '#zsiq_float',
    'iframe#gorgias-chat-container'
  ];

  // Survey & Feedback Selectors
  const SURVEY_CONTAINERS = [
    '#_hj_feedback_container',
    'div[class*="hotjar-feedback" i]',
    '#QSIFeedbackButton',
    'div[id*="survicate" i]',
    'div[class*="usabilla" i]',
    'div[id*="qualpro" i]'
  ];

  // Push Notification Prompt Selectors
  const NOTIFICATION_CONTAINERS = [
    '#onesignal-slidedown-container',
    '.onesignal-slidedown-container',
    '#onesignal-bell-container',
    '.onesignal-bell-container',
    '.webpush-prompt',
    'div[id*="push-notification" i]',
    'div[class*="notification-prompt" i]',
    'div[class*="push-prompt" i]'
  ];

  // Anti-adblock container selectors
  const ANTI_ADBLOCK_SELECTORS = [
    '#admiral-root',
    '.admiral-dialog',
    '.admiral-backdrop',
    'div[id^="admiral-"]',
    'div[class*="admiral-"]',
    '#bab-modal',
    '.bab-modal',
    '#adblock-modal',
    '.adblock-modal',
    '.adblock-overlay',
    '.adblock-wall',
    '.anti-adblock-container',
    'div[class*="adblock-wall"]',
    'div[id*="adblock-wall"]',
    'div[class*="ad-blocker-message"]',
    'div[class*="fc-ab-root"]',
    'div[class*="fc-dialog-container"]'
  ];

  // Forced sign-in and registration wall selectors
  const LOGIN_WALL_SELECTORS = [
    '.modal_signup_dialog',
    'div[id*="signup_wall" i]',
    'div[class*="signup_wall" i]',
    'div[id*="login_wall" i]',
    'div[class*="login_wall" i]',
    'div[class*="BaseSignupForm" i]',
    'div[id*="FullPageModal" i]',
    'div[class*="FullPageModal" i]',
    '#HdrModal',
    '#ContentWall',
    '#ContentWallHdr',
    'div[class*="hiding-wrapper" i]',
    'div[class*="hidingWrapper" i]',
    'div[class*="ContentWall" i]',
    'div[id*="ContentWall" i]',
    'div[data-test="content-wall"]',
    'div[data-test-id="full-page-signup-modal"]',
    '#desktop_unified_auth_container',
    'div[data-test-id="login-modal-default"]',
    'div[data-test-id="register-modal-default"]',
    'div[data-test-id="unauth-bottom-banner"]',
    'div[data-test-id="gift-wrap"]',
    '#login-modal',
    'auth-flow-modal',
    'reddit-drawer[modal-type="login"]',
    'div[slot="upsell-body"]',
    '.autobind_overlay',
    '.between_page_module',
    '.page_blur_promo',
    '.document_blur_promo',
    '#blocking_mask',
    'div[class*="sign-in-modal" i]',
    'div[class*="forced-login" i]',
    'div[id*="forced-login" i]',
    'div[class*="login-wall" i]',
    'div[id*="login-wall" i]',
    'div[class*="signup-wall" i]',
    'div[id*="signup-wall" i]',
    'div[class*="auth-modal" i]',
    'div[id*="auth-modal" i]'
  ];

  // Session Replay & Keystroke Spy tracking signatures (DLP)
  const SESSION_SPY_DOMAINS = [
    'static.hotjar.com',
    'script.hotjar.com',
    'fullstory.com',
    'cdn.logrocket.io',
    'cdn.lr-ingest.io',
    'clarity.ms',
    'smartlook.com',
    'inspectlet.com',
    'mouseflow.com',
    'crazyegg.com',
    'luckyorange.net'
  ];

  const SESSION_SPY_CONTAINERS = [
    'iframe[id*="_hjRemoteVarsFrame"]',
    'iframe[name*="_hjRemoteVarsFrame"]',
    '#_hj_feedback_container',
    'div[class*="hotjar-widget"]',
    'div[id*="clarity-"]',
    'div[class*="clarity-"]'
  ];

  // Scroll lock classes to neutralize
  const LOCK_CLASSES = [
    'sp-message-open',
    'didomi-popup-open',
    'modal-open',
    'no-scroll',
    'has-modal',
    'overflow-hidden',
    'prevent-scroll',
    'is-locked',
    'admiral-lock',
    'ab-lock',
    'adblock-lock',
    'signup-wall',
    'login-wall'
  ];

  /**
   * Cryptographic Audit Logging dispatcher (Compliance & DLP)
   */
  const lastLoggedEntries = new Set();
  function logIntervention(category, action, details) {
    if (!config.auditLogging) return;
    const key = `${category}:${action}:${details || ''}`;
    if (category !== 'formDlp') {
      if (lastLoggedEntries.has(key)) return;
      lastLoggedEntries.add(key);

      if (lastLoggedEntries.size > 200) {
        lastLoggedEntries.clear();
      }
    }

    try {
      chrome.runtime.sendMessage({
        action: 'recordAuditLog',
        entry: {
          domain: currentHostname,
          category: category,
          action: action,
          details: details ? details.slice(0, 120) : ''
        }
      }).catch(() => {});
    } catch (e) {}
  }

  /**
   * Safe element removal with telemetry
   */
  function eradicateElement(el, category) {
    if (!el || el.dataset.bcScrubbed) return false;
    try {
      el.dataset.bcScrubbed = 'true';
      el.style.setProperty('display', 'none', 'important');
      el.style.setProperty('opacity', '0', 'important');
      el.style.setProperty('visibility', 'hidden', 'important');
      el.style.setProperty('pointer-events', 'none', 'important');
      el.style.setProperty('height', '0', 'important');
      el.style.setProperty('z-index', '-99999', 'important');
      el.style.setProperty('contain', 'strict', 'important');
      el.style.setProperty('content-visibility', 'hidden', 'important');

      if (document.readyState === 'loading') {
        prepaintMetrics.nodesSuppressedPrepaint++;
      }

      if (el.parentNode && el.tagName !== 'BODY' && el.tagName !== 'HTML') {
        el.parentNode.removeChild(el);
      }

      blockedCount++;
      syncStats();
      const elIdentifier = el.id ? `#${el.id}` : (el.className && typeof el.className === 'string' ? `.${el.className.split(' ')[0]}` : (el.tagName ? el.tagName.toLowerCase() : 'element'));
      logIntervention(category || 'element', 'suppressed', elIdentifier);
      return true;
    } catch (e) {
      return false;
    }
  }

  /**
   * Dispatch realistic synthetic click events
   */
  function dispatchAuthenticClick(element) {
    if (!element) return;
    try {
      const opts = { bubbles: true, cancelable: true, view: window };
      element.dispatchEvent(new PointerEvent('pointerdown', opts));
      element.dispatchEvent(new MouseEvent('mousedown', opts));
      element.dispatchEvent(new PointerEvent('pointerup', opts));
      element.dispatchEvent(new MouseEvent('mouseup', opts));
      element.dispatchEvent(new MouseEvent('click', opts));
      if (typeof element.click === 'function') {
        element.click();
      }
    } catch (e) {}
  }

  /**
   * Send live blocked count to background worker
   */
  let syncTimer = null;
  function syncStats() {
    if (syncTimer) return;
    syncTimer = setTimeout(() => {
      syncTimer = null;
      try {
        chrome.runtime.sendMessage({
          action: 'updateCount',
          count: blockedCount,
          domain: currentHostname
        }).catch(() => {});
      } catch (e) {}
    }, 200);
  }

  /**
   * 1. Smart Cookie Consent Auto-Reject & Container Eraser
   */
  function sweepCookieWalls() {
    if (!config.blockCookies) return;

    try {
      const candidates = document.querySelectorAll('button, [role="button"], a.button, input[type="button"]');
      candidates.forEach(btn => {
        if (btn.dataset.bcChecked) return;
        btn.dataset.bcChecked = 'true';

        const label = (
          (btn.innerText || '') + ' ' +
          (btn.getAttribute('aria-label') || '') + ' ' +
          (btn.getAttribute('title') || '') + ' ' +
          (btn.value || '')
        ).trim().toLowerCase();

        const matchesReject = REJECT_PHRASES.some(phrase => label === phrase || label.startsWith(phrase + ' '));

        if (matchesReject) {
          const container = btn.closest('div, section, aside, [role="dialog"], [role="alertdialog"], [id*="sp_message" i], [class*="sp_message" i], [id*="consent" i], [class*="consent" i], [id*="cookie" i], [class*="cookie" i]');
          if (container) {
            dispatchAuthenticClick(btn);
            setTimeout(() => {
              eradicateElement(container, 'cookie-wall');
              breakScrollLock();
            }, 80);
          }
        }
      });
    } catch (e) {}

    CMP_CONTAINERS.forEach(selector => {
      try {
        const matches = document.querySelectorAll(selector);
        matches.forEach(el => eradicateElement(el, 'cookie-cmp'));
      } catch (e) {}
    });

    try {
      const backdrops = document.querySelectorAll('.sp_veil, div[class*="sp_veil"], div[id*="sp_veil"], div[class*="ot-fade-in"], div[class*="cookie-backdrop"]');
      backdrops.forEach(b => eradicateElement(b, 'veil'));
    } catch (e) {}
  }

  /**
   * 2. Live Chat Widgets Sweeper
   */
  function sweepChatWidgets() {
    if (!config.blockChats) return;
    CHAT_CONTAINERS.forEach(selector => {
      try {
        const matches = document.querySelectorAll(selector);
        matches.forEach(el => eradicateElement(el, 'chat'));
      } catch (e) {}
    });
  }

  /**
   * 3. Survey & Feedback Widgets
   */
  function sweepSurveys() {
    if (!config.blockSurveys) return;
    SURVEY_CONTAINERS.forEach(selector => {
      try {
        const matches = document.querySelectorAll(selector);
        matches.forEach(el => eradicateElement(el, 'survey'));
      } catch (e) {}
    });
  }

  /**
   * 3b. Push Notification Prompts
   */
  function sweepNotificationPrompts() {
    if (!config.blockNotifications) return;
    NOTIFICATION_CONTAINERS.forEach(selector => {
      try {
        const matches = document.querySelectorAll(selector);
        matches.forEach(el => eradicateElement(el, 'notification-prompt'));
      } catch (e) {}
    });

    try {
      const dialogs = document.querySelectorAll('div[role="dialog"], div[role="alertdialog"], div[class*="notification" i], div[class*="push" i]');
      dialogs.forEach(el => {
        if (el.dataset.bcScrubbed) return;
        const style = window.getComputedStyle(el);
        if (style.position !== 'fixed' && style.position !== 'sticky') return;
        if ((parseInt(style.zIndex, 10) || 0) <= 50) return;
        const txt = (el.innerText || '').toLowerCase();
        if (
          txt.includes('allow notifications') ||
          txt.includes('enable notifications') ||
          txt.includes('turn on notifications') ||
          txt.includes('send you notifications')
        ) {
          eradicateElement(el, 'notification-prompt');
        }
      });
    } catch (e) {}
  }

  /**
   * 4. Newsletter & Lead-Gen Modals (Heuristic)
   */
  function sweepNewsletterModals() {
    if (!config.blockNewsletters) return;

    const promos = document.querySelectorAll('#desktop-dynamic-upsell-dialog, .desktop-dynamic-upsell-dialog, div[id^="om-"], div[class*="om-holder"], #privy-container, .klaviyo-form, .sumo-popup, .upsell-modal');
    promos.forEach(p => eradicateElement(p, 'promo'));

    try {
      const emailInputs = document.querySelectorAll('input[type="email"], input[name*="email" i], input[placeholder*="email" i]');
      emailInputs.forEach(input => {
        let parent = input.parentElement;
        let depth = 0;
        while (parent && parent !== document.body && depth < 8) {
          const style = window.getComputedStyle(parent);
          const isModal = (style.position === 'fixed' || style.position === 'sticky') && parseInt(style.zIndex, 10) > 80;
          if (isModal) {
            const txt = (parent.innerText || '').toLowerCase();
            if (txt.includes('newsletter') || txt.includes('subscribe') || txt.includes('sign up') || txt.includes('discount') || txt.includes('% off')) {
              const prev = parent.previousElementSibling;
              if (prev && window.getComputedStyle(prev).position === 'fixed') {
                eradicateElement(prev, 'backdrop');
              }
              eradicateElement(parent, 'newsletter-modal');
              breakScrollLock();
              break;
            }
          }
          parent = parent.parentElement;
          depth++;
        }
      });
    } catch (e) {}
  }

  /**
   * 5. Unblur Content & Soft-Paywall Breaker
   */
  function sweepPaywallBlurs() {
    if (!config.unblurContent) return;

    try {
      // 1. Remove inline/class blur filters
      const blurred = document.querySelectorAll('[style*="blur("], [class*="blur"]');
      blurred.forEach(el => {
        const style = window.getComputedStyle(el);
        if (style.filter && style.filter.includes('blur')) {
          el.style.setProperty('filter', 'none', 'important');
          el.style.setProperty('-webkit-filter', 'none', 'important');
          el.style.setProperty('backdrop-filter', 'none', 'important');
          el.style.setProperty('user-select', 'text', 'important');
        }
      });

      // 2. Uncap artificially truncated article bodies
      const truncated = document.querySelectorAll('article, [class*="article-body"], [class*="post-content"], [class*="story-body"], [id*="article-body"]');
      truncated.forEach(el => {
        const style = window.getComputedStyle(el);
        if (style.maxHeight && style.maxHeight !== 'none' && parseInt(style.maxHeight, 10) < 650) {
          el.style.setProperty('max-height', 'none', 'important');
          el.style.setProperty('height', 'auto', 'important');
          el.style.setProperty('overflow', 'visible', 'important');
        }
      });

      // 3. Remove paywall fade-out overlays
      const fadeOverlays = document.querySelectorAll('[class*="paywall-overlay"], [class*="fade-out"], [class*="gradient-overlay"], [class*="truncate-overlay"], [id*="paywall-overlay"]');
      fadeOverlays.forEach(o => eradicateElement(o, 'fade-overlay'));
    } catch (e) {}
  }

  /**
   * 6. Anti-Adblock Wall Bypasser (Admiral, BlockAdBlock, Funding Choices)
   */
  function sweepAntiAdblockWalls() {
    if (!config.blockAntiAdblock) return;

    // A. Specific anti-adblock framework selectors
    ANTI_ADBLOCK_SELECTORS.forEach(sel => {
      try {
        const elements = document.querySelectorAll(sel);
        elements.forEach(el => {
          eradicateElement(el, 'anti-adblock');
          breakScrollLock();
        });
      } catch (e) {}
    });

    // B. Heuristic scan for anti-adblock detection dialogs
    try {
      const modals = document.querySelectorAll('div, section, aside, [role="dialog"]');
      modals.forEach(el => {
        if (el.dataset.bcScrubbed) return;
        const style = window.getComputedStyle(el);
        const isOverlay = (style.position === 'fixed' || style.position === 'sticky') && parseInt(style.zIndex, 10) > 80;
        if (isOverlay) {
          const text = (el.innerText || '').toLowerCase();
          const matchesAntiAdblock = (
            text.includes('ad blocker detected') ||
            text.includes('adblock detected') ||
            text.includes('disable your ad blocker') ||
            text.includes('turn off your ad blocker') ||
            text.includes('disable adblock') ||
            text.includes('please whitelist our website') ||
            text.includes('using an ad blocker') ||
            text.includes('ad-blocker detected')
          );

          if (matchesAntiAdblock) {
            const prev = el.previousElementSibling;
            if (prev && window.getComputedStyle(prev).position === 'fixed') {
              eradicateElement(prev, 'anti-adblock-backdrop');
            }
            eradicateElement(el, 'anti-adblock-heuristic');
            breakScrollLock();
          }
        }
      });
    } catch (e) {}
  }

  /**
   * 7. Forced Sign-In & Login Wall Destroyer (Quora, Glassdoor, Pinterest, Scribd)
   */
  function sweepLoginWalls() {
    if (!config.blockLoginWalls) return;

    // A. Framework and target-specific selectors
    LOGIN_WALL_SELECTORS.forEach(sel => {
      try {
        const elements = document.querySelectorAll(sel);
        elements.forEach(el => {
          eradicateElement(el, 'login-wall');
          breakScrollLock();
        });
      } catch (e) {}
    });

    // B. Target-specific DOM unclamping and restoration
    // 1. Quora answers unmasking
    if (currentHostname.includes('quora.com')) {
      try {
        const blurredBoxes = document.querySelectorAll('.q-box, .q-text, div[class*="TruncatedWrapper"]');
        blurredBoxes.forEach(box => {
          if (box.style.filter && box.style.filter.includes('blur')) {
            box.style.setProperty('filter', 'none', 'important');
            box.style.setProperty('user-select', 'text', 'important');
          }
          if (box.style.maxHeight && box.style.maxHeight !== 'none') {
            box.style.setProperty('max-height', 'none', 'important');
            box.style.setProperty('height', 'auto', 'important');
            box.style.setProperty('overflow', 'visible', 'important');
          }
        });
      } catch (e) {}
    }

    // 2. Glassdoor review and salary unclamping
    if (currentHostname.includes('glassdoor.com')) {
      try {
        const truncatedReviews = document.querySelectorAll('div[id*="ReviewContent"], div[class*="reviewContent"], div[class*="ReviewText"], .gdReview');
        truncatedReviews.forEach(r => {
          r.style.setProperty('max-height', 'none', 'important');
          r.style.setProperty('height', 'auto', 'important');
          r.style.setProperty('overflow', 'visible', 'important');
          r.style.setProperty('filter', 'none', 'important');
        });
        const backdrops = document.querySelectorAll('.modal_backdrop, div[class*="modal_backdrop"]');
        backdrops.forEach(b => eradicateElement(b, 'glassdoor-backdrop'));
      } catch (e) {}
    }

    // 3. Scribd / SlideShare document page unblurring
    if (currentHostname.includes('scribd.com') || currentHostname.includes('slideshare.net')) {
      try {
        const blurredPages = document.querySelectorAll('.page_blur_promo, .document_blur_promo, .blurred_page, [class*="blurred_page"]');
        blurredPages.forEach(p => {
          p.style.setProperty('filter', 'none', 'important');
          p.style.setProperty('-webkit-filter', 'none', 'important');
        });
      } catch (e) {}
    }

    // C. Heuristic scan for forced signup/login modals
    try {
      const overlays = document.querySelectorAll('div, section, aside, [role="dialog"], [role="alertdialog"]');
      overlays.forEach(el => {
        if (el.dataset.bcScrubbed) return;
        const style = window.getComputedStyle(el);
        const isOverlay = (style.position === 'fixed' || style.position === 'sticky') && parseInt(style.zIndex, 10) > 80;
        if (isOverlay) {
          const text = (el.innerText || '').toLowerCase();
          const matchesLoginWall = (
            text.includes('sign up to continue reading') ||
            text.includes('sign in to continue reading') ||
            text.includes('log in to continue reading') ||
            text.includes('create an account to continue reading') ||
            text.includes('sign up to read the rest') ||
            text.includes('sign in to read the rest') ||
            text.includes('join to view full') ||
            text.includes('create a free account to continue')
          );

          if (matchesLoginWall) {
            const prev = el.previousElementSibling;
            if (prev && window.getComputedStyle(prev).position === 'fixed') {
              eradicateElement(prev, 'login-wall-backdrop');
            }
            eradicateElement(el, 'login-wall-heuristic');
            breakScrollLock();
          }
        }
      });
    } catch (e) {}
  }

  /**
   * 6. Universal Selection & Right-Click Unlocker
   */
  let selectionUnlocked = false;
  function enableSelectionAndCopy() {
    if (!config.unlockCopy || selectionUnlocked) return;
    selectionUnlocked = true;

    // Force user-select text
    try {
      document.documentElement.style.setProperty('-webkit-user-select', 'text', 'important');
      document.documentElement.style.setProperty('user-select', 'text', 'important');
    } catch (e) {}

    // Neutralize capture-phase blockers
    const events = ['contextmenu', 'selectstart', 'dragstart'];
    events.forEach(evtName => {
      window.addEventListener(evtName, (e) => {
        if (!config.unlockCopy) return;
        e.stopPropagation();
      }, true);
    });

    // Clear inline property overrides
    try {
      document.oncontextmenu = null;
      document.onselectstart = null;
      if (document.body) {
        document.body.oncontextmenu = null;
        document.body.onselectstart = null;
      }
    } catch (e) {}

    // Sanitize clipboard pollution on copy
    document.addEventListener('copy', (e) => {
      if (!config.unlockCopy) return;
      const selection = window.getSelection();
      if (!selection || selection.isCollapsed) return;
      const cleanText = selection.toString();
      if (cleanText && e.clipboardData) {
        e.stopImmediatePropagation();
        e.preventDefault();
        e.clipboardData.setData('text/plain', cleanText);
      }
    }, true);
  }

  /**
   * 7. Clean URL Tracking Parameters on Copy
   */
  let urlCleanerAttached = false;
  function attachUrlCleaner() {
    if (urlCleanerAttached) return;
    urlCleanerAttached = true;

    document.addEventListener('copy', (e) => {
      if (!config.cleanUrls) return;
      const selection = window.getSelection();
      if (!selection || selection.isCollapsed) return;
      const rawText = selection.toString().trim();

      if (rawText.startsWith('http://') || rawText.startsWith('https://')) {
        try {
          const parsed = new URL(rawText);
          let cleaned = false;
          TRACKING_PARAMS.forEach(param => {
            if (parsed.searchParams.has(param)) {
              parsed.searchParams.delete(param);
              cleaned = true;
            }
          });
          if (cleaned && e.clipboardData) {
            e.stopImmediatePropagation();
            e.preventDefault();
            e.clipboardData.setData('text/plain', parsed.toString());
            logIntervention('url-tracker', 'sanitized', parsed.hostname);
          }
        } catch (err) {}
      }
    }, true);
  }

  /**
   * 8. Bidirectional Clipboard DLP & Zero-Width Watermark Sanitizer
   * Inbound: Scrubs invisible zero-width characters (steganographic tracking watermarks)
   * Outbound: Detects sensitive API keys / credentials and prevents unauthorized background paste siphoning
   */
  const ZERO_WIDTH_REGEX = /(?:\u200B|\u200C|\u200D|\uFEFF|\u2060|\u180E|\u200E|\u200F|[\u202A-\u202E])/g;

  const BUILTIN_DLP_DETECTORS = [
    { label: 'AWS Access Key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
    { label: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/ },
    { label: 'AI / API Secret Key', regex: /\bsk-(?:proj-|ant-)?[a-zA-Z0-9_-]{20,}\b/ },
    { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
    { label: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
    { label: 'Stripe Live Key', regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/ },
    { label: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
    { label: 'Bearer Token', regex: /\bBearer\s+[a-zA-Z0-9_\-\.]{40,}\b/ },
    { label: 'JWT Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
    { label: 'Database Credentials URI', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+/i },
    { label: 'US SSN (PII)', regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/ }
  ];

  const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;
  const HIGH_RISK_FILENAME_REGEX = /(?:^|\/)(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|credentials\.json|service-account[^/]*\.json|.*secrets.*\.(?:json|ya?ml|env|txt)|[^/]+\.(?:pem|key|p12|pfx|kdbx)|\.npmrc|\.pypirc|\.netrc)$/i;
  const SCANNABLE_EXT_REGEX = /\.(?:txt|csv|tsv|json|ya?ml|xml|sql|log|md|ini|conf|cfg|properties|env|js|ts|py|sh|rb|go|java|cs|php|html?|pem|key)$/i;

  let cachedCustomPatternSig = '';
  let cachedCustomRegexes = [];

  function isWhitelistedHost() {
    if (!currentHostname || !Array.isArray(config.whitelistedDomains)) return false;
    return config.whitelistedDomains.some((d) => {
      if (typeof d !== 'string') return false;
      const clean = d.trim().toLowerCase();
      if (!clean) return false;
      return currentHostname === clean || currentHostname.endsWith('.' + clean);
    });
  }

  function isLuhnValid(digits) {
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let alternate = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = parseInt(digits[i], 10);
      if (Number.isNaN(n)) return false;
      if (alternate) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alternate = !alternate;
    }
    return sum % 10 === 0;
  }

  function getCompiledCustomDlpRegexes() {
    const rawList = Array.isArray(config.dlpCustomPatterns) ? config.dlpCustomPatterns : [];
    const sig = JSON.stringify(rawList);
    if (sig === cachedCustomPatternSig) return cachedCustomRegexes;

    cachedCustomPatternSig = sig;
    cachedCustomRegexes = [];

    rawList.forEach((raw, idx) => {
      if (typeof raw !== 'string') return;
      const trimmed = raw.trim();
      if (!trimmed || trimmed.length > 512) return;
      try {
        let pattern = trimmed;
        let flags = 'i';
        const slashMatch = trimmed.match(/^\/(.+)\/([a-z]*)$/i);
        if (slashMatch) {
          pattern = slashMatch[1];
          flags = slashMatch[2].replace(/[gy]/g, '') || '';
        }
        cachedCustomRegexes.push({
          label: `Custom Policy Regex #${idx + 1}`,
          regex: new RegExp(pattern, flags)
        });
      } catch (e) {}
    });

    return cachedCustomRegexes;
  }

  function inspectPayloadForSecrets(text) {
    if (typeof text !== 'string' || !text) return null;
    const sample = text.length > 524288 ? text.slice(0, 524288) : text;

    for (const detector of BUILTIN_DLP_DETECTORS) {
      if (detector.regex.test(sample)) {
        return detector.label;
      }
    }

    CARD_CANDIDATE_REGEX.lastIndex = 0;
    let match;
    while ((match = CARD_CANDIDATE_REGEX.exec(sample)) !== null) {
      const digits = match[0].replace(/\D/g, '');
      if (isLuhnValid(digits)) {
        return 'Payment Card (PCI)';
      }
    }

    const customList = getCompiledCustomDlpRegexes();
    for (const custom of customList) {
      if (custom.regex.test(sample)) {
        return custom.label;
      }
    }

    return null;
  }

  function showDlpToast(title, detail, isBlocked) {
    try {
      const existing = document.getElementById('browseclean-dlp-toast');
      if (existing) existing.remove();

      const toast = document.createElement('div');
      toast.id = 'browseclean-dlp-toast';
      toast.style.cssText = [
        'position:fixed',
        'bottom:20px',
        'right:20px',
        'z-index:2147483647',
        'max-width:360px',
        'background:#121215',
        'color:#f4f4f5',
        `border:1px solid ${isBlocked ? '#ef4444' : '#f59e0b'}`,
        `border-left:4px solid ${isBlocked ? '#ef4444' : '#f59e0b'}`,
        'border-radius:8px',
        'padding:12px 14px',
        'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif',
        'font-size:12px',
        'line-height:1.45',
        'box-shadow:0 12px 28px rgba(0,0,0,0.45)'
      ].join(';');

      const heading = document.createElement('div');
      heading.style.cssText = `font-weight:700;margin-bottom:4px;color:${isBlocked ? '#fca5a5' : '#fcd34d'};`;
      heading.textContent = title;

      const body = document.createElement('div');
      body.style.cssText = 'color:#d4d4d8;';
      body.textContent = detail;

      toast.appendChild(heading);
      toast.appendChild(body);
      (document.body || document.documentElement).appendChild(toast);
      setTimeout(() => {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 5000);
    } catch (e) {}
  }

  function handleDlpDetection(vector, matchLabel, extraInfo) {
    const mode = config.dlpEnforcementMode === 'audit' ? 'audit' : 'block';
    const isBlocked = mode === 'block';
    const action = `${vector}_secret_${isBlocked ? 'blocked' : 'audited'}`;
    const details = `${matchLabel} detected during ${vector.replace(/_/g, ' ')}${extraInfo ? ` (${extraInfo})` : ''}`;

    if (isBlocked) {
      blockedCount++;
      syncStats();
    }
    logIntervention('formDlp', action, details);
    showDlpToast(
      isBlocked ? 'BrowseClean DLP: Exfiltration Blocked' : 'BrowseClean DLP: Exfiltration Audited',
      `${matchLabel} flagged on ${currentHostname || 'this site'}${extraInfo ? ` (${extraInfo})` : ''}.`,
      isBlocked
    );
    return isBlocked;
  }

  function isScannableTextFile(file) {
    if (!file) return false;
    if (file.type && (file.type.startsWith('text/') || file.type === 'application/json' || file.type === 'application/xml' || file.type === 'application/javascript')) {
      return true;
    }
    return SCANNABLE_EXT_REGEX.test(file.name || '');
  }

  function inspectFileListSyncAndAsync(fileList, vector, onAsyncViolation) {
    if (!fileList || !fileList.length) return false;
    for (let i = 0; i < fileList.length; i++) {
      const file = fileList[i];
      if (!file) continue;
      const name = file.name || 'unnamed_file';
      if (HIGH_RISK_FILENAME_REGEX.test(name)) {
        return handleDlpDetection(vector, 'High-Risk Credential File', name);
      }
      if (isScannableTextFile(file) && file.size <= 5 * 1024 * 1024 && typeof file.slice === 'function') {
        file.slice(0, 524288).text().then((content) => {
          if (!isCleanActive || !config.uploadPasteDlp || isWhitelistedHost()) return;
          const matchLabel = inspectPayloadForSecrets(content);
          if (matchLabel) {
            const shouldBlock = handleDlpDetection(vector, matchLabel, name);
            if (shouldBlock && typeof onAsyncViolation === 'function') {
              onAsyncViolation(file, matchLabel);
            }
          }
        }).catch(() => {});
      }
    }
    return false;
  }

  let exfiltrationDlpAttached = false;
  function attachExfiltrationDlp() {
    if (exfiltrationDlpAttached) return;
    exfiltrationDlpAttached = true;

    // 1. Paste inspection (text + pasted files)
    document.addEventListener('paste', (e) => {
      if (!isCleanActive || !config.uploadPasteDlp || isWhitelistedHost()) return;
      const dt = e.clipboardData;
      if (!dt) return;

      const text = dt.getData('text/plain') || dt.getData('text/html') || '';
      const matchLabel = inspectPayloadForSecrets(text);
      if (matchLabel) {
        const shouldBlock = handleDlpDetection('paste', matchLabel);
        if (shouldBlock) {
          e.stopImmediatePropagation();
          e.preventDefault();
          return;
        }
      }

      if (dt.files && dt.files.length > 0) {
        const syncBlocked = inspectFileListSyncAndAsync(dt.files, 'paste');
        if (syncBlocked) {
          e.stopImmediatePropagation();
          e.preventDefault();
        }
      }
    }, true);

    // 2. Form submission inspection (text inputs, textareas, and attached file inputs)
    document.addEventListener('submit', (e) => {
      if (!isCleanActive || !config.uploadPasteDlp || isWhitelistedHost()) return;
      const form = e.target;
      if (!form || !form.querySelectorAll) return;

      const fileInputs = form.querySelectorAll('input[type="file"]');
      for (const fi of fileInputs) {
        if (fi.dataset.bcDlpFlagged === 'true' && config.dlpEnforcementMode !== 'audit') {
          fi.value = '';
          e.stopImmediatePropagation();
          e.preventDefault();
          handleDlpDetection('form_post', 'Flagged Sensitive File Upload');
          return;
        }
        if (fi.files && fi.files.length > 0) {
          for (let i = 0; i < fi.files.length; i++) {
            const fname = fi.files[i].name || '';
            if (HIGH_RISK_FILENAME_REGEX.test(fname)) {
              const shouldBlock = handleDlpDetection('form_post', 'High-Risk Credential File', fname);
              if (shouldBlock) {
                fi.value = '';
                e.stopImmediatePropagation();
                e.preventDefault();
                return;
              }
            }
          }
        }
      }

      const fields = form.querySelectorAll('textarea, input:not([type="password"]):not([type="file"]):not([type="hidden"])');
      for (const field of fields) {
        const val = field.value || '';
        const matchLabel = inspectPayloadForSecrets(val);
        if (matchLabel) {
          const fieldName = field.name || field.id || field.tagName.toLowerCase();
          const shouldBlock = handleDlpDetection('form_post', matchLabel, fieldName);
          if (shouldBlock) {
            e.stopImmediatePropagation();
            e.preventDefault();
            return;
          }
        }
      }
    }, true);

    // 3. File-picker upload inspection (<input type="file">)
    document.addEventListener('change', (e) => {
      if (!isCleanActive || !config.uploadPasteDlp || isWhitelistedHost()) return;
      const target = e.target;
      if (!target || target.tagName !== 'INPUT' || target.type !== 'file') return;

      delete target.dataset.bcDlpFlagged;
      if (!target.files || !target.files.length) return;

      const syncBlocked = inspectFileListSyncAndAsync(target.files, 'file_upload', () => {
        target.dataset.bcDlpFlagged = 'true';
        try { target.value = ''; } catch (err) {}
      });
      if (syncBlocked) {
        target.dataset.bcDlpFlagged = 'true';
        try { target.value = ''; } catch (err) {}
        e.stopImmediatePropagation();
        e.preventDefault();
      }
    }, true);

    // 4. Drag-and-drop payload and file inspection
    document.addEventListener('drop', (e) => {
      if (!isCleanActive || !config.uploadPasteDlp || isWhitelistedHost()) return;
      const dt = e.dataTransfer;
      if (!dt) return;

      const text = dt.getData('text/plain') || '';
      const matchLabel = inspectPayloadForSecrets(text);
      if (matchLabel) {
        const shouldBlock = handleDlpDetection('file_drop', matchLabel, 'dropped text');
        if (shouldBlock) {
          e.stopImmediatePropagation();
          e.preventDefault();
          return;
        }
      }

      if (dt.files && dt.files.length > 0) {
        const syncBlocked = inspectFileListSyncAndAsync(dt.files, 'file_drop');
        if (syncBlocked) {
          e.stopImmediatePropagation();
          e.preventDefault();
        }
      }
    }, true);
  }

  const DEFAULT_RISKY_DOWNLOAD_EXTS = [
    'exe', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'hta', 'scr',
    'dmg', 'pkg', 'iso', 'sh', 'pem', 'key', 'p12', 'pfx', 'kdbx'
  ];

  function getEffectiveRiskyExtensions() {
    const custom = Array.isArray(config.riskyDownloadExtensions)
      ? config.riskyDownloadExtensions.map((e) => String(e || '').trim().toLowerCase().replace(/^\.+/, '')).filter(Boolean)
      : [];
    return custom.length > 0
      ? Array.from(new Set(DEFAULT_RISKY_DOWNLOAD_EXTS.concat(custom)))
      : DEFAULT_RISKY_DOWNLOAD_EXTS;
  }

  function extractDownloadExtension(anchor) {
    if (!anchor) return '';
    const downloadAttr = typeof anchor.getAttribute === 'function' ? (anchor.getAttribute('download') || '') : (anchor.download || '');
    const hrefAttr = typeof anchor.getAttribute === 'function' ? (anchor.getAttribute('href') || anchor.href || '') : (anchor.href || '');
    const candidates = [downloadAttr];
    if (hrefAttr && !/^javascript:/i.test(hrefAttr)) {
      try {
        const parsed = new URL(hrefAttr, window.location.href);
        candidates.push(parsed.pathname || '');
      } catch (e) {
        candidates.push(String(hrefAttr).split(/[?#]/)[0]);
      }
    }
    for (const candidate of candidates) {
      const base = String(candidate || '').trim().split('/').pop() || '';
      const dotIdx = base.lastIndexOf('.');
      if (dotIdx > 0 && dotIdx < base.length - 1) {
        const ext = base.slice(dotIdx + 1).toLowerCase();
        if (/^[a-z0-9]{1,10}$/.test(ext)) return ext;
      }
    }
    return '';
  }

  let downloadGuardAttached = false;
  function attachDownloadRiskGuard() {
    if (downloadGuardAttached) return;
    downloadGuardAttached = true;

    document.addEventListener('click', (e) => {
      if (!isCleanActive || !config.blockRiskyDownloads || isWhitelistedHost()) return;
      const target = e.target;
      const anchor = target && typeof target.closest === 'function'
        ? target.closest('a[href], a[download]')
        : (target && target.tagName === 'A' ? target : null);
      if (!anchor) return;

      const ext = extractDownloadExtension(anchor);
      if (!ext) return;

      const riskySet = getEffectiveRiskyExtensions();
      if (!riskySet.includes(ext)) return;

      e.stopImmediatePropagation();
      e.preventDefault();
      blockedCount++;
      syncStats();
      logIntervention('riskyDownload', 'risky_download_blocked', `Blocked .${ext} download trigger on ${currentHostname || 'page'}`);
      showDlpToast(
        'BrowseClean Guard: Risky Download Blocked',
        `Downloading .${ext} executables or key files is restricted by enterprise policy.`,
        true
      );
    }, true);
  }

  function isDangerousLinkUri(rawHref) {
    if (!rawHref || typeof rawHref !== 'string') return false;
    const normalized = rawHref.replace(/[\u0000-\u001F\u007F\s]+/g, '').toLowerCase();
    return /^(?:data:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml)|vbscript:)/.test(normalized);
  }

  function ensureRelToken(anchor, requiredTokens) {
    if (!anchor) return;
    const existing = typeof anchor.getAttribute === 'function' ? (anchor.getAttribute('rel') || '') : (anchor.rel || '');
    const tokens = String(existing).trim().split(/\s+/).filter(Boolean);
    let changed = false;
    requiredTokens.forEach((tok) => {
      if (!tokens.some((t) => t.toLowerCase() === tok)) {
        tokens.push(tok);
        changed = true;
      }
    });
    if (changed) {
      const nextRel = tokens.join(' ');
      if (typeof _nativeSetAttribute === 'function' && typeof anchor.setAttribute === 'function') {
        try {
          _nativeSetAttribute.call(anchor, 'rel', nextRel);
        } catch (e) {
          anchor.rel = nextRel;
        }
      } else {
        anchor.rel = nextRel;
      }
    }
  }

  let openerChecked = false;
  function neutralizeCrossOriginOpener() {
    if (openerChecked || !isCleanActive || !config.linkSafetyShield || isWhitelistedHost()) return;
    openerChecked = true;
    try {
      if (window.opener && document.referrer) {
        const refHost = new URL(document.referrer).hostname.toLowerCase();
        if (refHost && refHost !== currentHostname) {
          window.opener = null;
        }
      }
    } catch (e) {}
  }

  function hardenExternalLinkTargets() {
    if (!isCleanActive || !config.linkSafetyShield || isWhitelistedHost()) return;
    try {
      const anchors = document.querySelectorAll('a[target="_blank"][href]');
      anchors.forEach((anchor) => {
        const href = typeof anchor.getAttribute === 'function' ? (anchor.getAttribute('href') || '') : (anchor.href || '');
        if (!href) return;
        try {
          const parsed = new URL(href, window.location.href);
          if (parsed.hostname && parsed.hostname.toLowerCase() !== currentHostname) {
            ensureRelToken(anchor, ['noopener', 'noreferrer']);
          }
        } catch (e) {}
      });
    } catch (e) {}
  }

  let linkSafetyAttached = false;
  function attachLinkSafetyShield() {
    if (linkSafetyAttached) return;
    linkSafetyAttached = true;

    document.addEventListener('click', (e) => {
      if (!isCleanActive || !config.linkSafetyShield || isWhitelistedHost()) return;
      const target = e.target;
      const anchor = target && typeof target.closest === 'function'
        ? target.closest('a[href], area[href]')
        : (target && target.tagName === 'A' ? target : null);
      if (!anchor) return;

      const hrefAttr = typeof anchor.getAttribute === 'function' ? (anchor.getAttribute('href') || anchor.href || '') : (anchor.href || '');
      if (!hrefAttr) return;

      if (isDangerousLinkUri(hrefAttr)) {
        e.stopImmediatePropagation();
        e.preventDefault();
        blockedCount++;
        syncStats();
        logIntervention('linkShield', 'dangerous_uri_blocked', `Blocked dangerous executable/HTML link scheme on ${currentHostname || 'page'}`);
        showDlpToast(
          'BrowseClean Shield: Dangerous Link Blocked',
          'Navigation to an inline HTML/SVG/VBScript execution link was blocked for endpoint safety.',
          true
        );
        return;
      }

      try {
        const parsed = new URL(hrefAttr, window.location.href);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          const destHost = parsed.hostname.toLowerCase();
          if (destHost && destHost !== currentHostname && (anchor.target || '').toLowerCase() === '_blank') {
            ensureRelToken(anchor, ['noopener', 'noreferrer']);
          }
          const destWhitelisted = Array.isArray(config.whitelistedDomains) && config.whitelistedDomains.some((d) => {
            const clean = String(d || '').trim().toLowerCase();
            return clean && (destHost === clean || destHost.endsWith('.' + clean));
          });
          if (!destWhitelisted && config.blockPhishingSpoofs) {
            const spoof = detectPhishingSpoof(destHost);
            if (spoof) {
              e.stopImmediatePropagation();
              e.preventDefault();
              blockedCount++;
              syncStats();
              logIntervention('phishing', 'deceptive_link_blocked', `Blocked deceptive ${spoof.type} link target (${destHost})`);
              showDlpToast(
                'BrowseClean Phishing Shield: Deceptive Link Blocked',
                `Blocked outbound navigation to lookalike/Punycode domain "${destHost}" (${spoof.reason}).`,
                true
              );
            }
          }
        }
      } catch (err) {}
    }, true);
  }

  let clipboardDlpAttached = false;
  function attachClipboardDlp() {
    if (clipboardDlpAttached) return;
    clipboardDlpAttached = true;

    // 1. Intercept copy and cut events in capturing phase
    const handleCopyCut = (e) => {
      if (!config.clipboardDlp) return;
      const selection = window.getSelection();
      let text = selection ? selection.toString() : '';

      const activeEl = document.activeElement;
      if (!text && activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA')) {
        const start = activeEl.selectionStart;
        const end = activeEl.selectionEnd;
        if (typeof start === 'number' && typeof end === 'number' && start !== end) {
          text = activeEl.value.substring(start, end);
        }
      }

      if (!text) return;

      let sanitizedText = text;
      let modified = false;

      // Inbound: Strip zero-width tracking watermarks
      if (ZERO_WIDTH_REGEX.test(text)) {
        sanitizedText = text.replace(ZERO_WIDTH_REGEX, '');
        modified = true;
        blockedCount++;
        syncStats();
        logIntervention('clipboard-dlp', 'watermark_stripped', 'Sanitized zero-width tracking watermarks from copied text');
      }

      // Outbound: Detect high-risk corporate API tokens on non-whitelisted sites
      const secretMatch = !isWhitelistedHost() ? inspectPayloadForSecrets(text) : null;
      if (secretMatch) {
        logIntervention('clipboard-dlp', 'credential_copy_audited', `${secretMatch} detected in clipboard payload`);
      }

      if (modified && e.clipboardData) {
        e.stopImmediatePropagation();
        e.preventDefault();
        e.clipboardData.setData('text/plain', sanitizedText);
      }
    };

    document.addEventListener('copy', handleCopyCut, true);
    document.addEventListener('cut', handleCopyCut, true);

    // 2. Prevent unauthorized background paste siphoning
    document.addEventListener('paste', (e) => {
      if (!config.clipboardDlp) return;
      const target = e.target;
      const isInput = target && (
        target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.isContentEditable ||
        (target.getAttribute && target.getAttribute('contenteditable') === 'true')
      );

      if (!isInput && e.isTrusted === false) {
        e.stopImmediatePropagation();
        e.preventDefault();
        blockedCount++;
        syncStats();
        logIntervention('clipboard-dlp', 'paste_siphoning_blocked', 'Blocked synthetic paste event on non-editable element');
      }
    }, true);
  }

  /**
   * 9. Custom User Selectors
   */
  function hostnameMatchesRuleDomain(hostname, ruleDomain) {
    const cleanHost = String(hostname || '').trim().toLowerCase();
    const cleanRule = String(ruleDomain || '').trim().toLowerCase().replace(/^\.+/, '');
    if (!cleanRule) return true;
    return cleanHost === cleanRule || cleanHost.endsWith('.' + cleanRule);
  }

  function sweepCustomSelectors() {
    if (!config.customSelectors || !config.customSelectors.length) return;
    config.customSelectors.forEach(rule => {
      try {
        if (!rule || !rule.selector) return;
        if (hostnameMatchesRuleDomain(currentHostname, rule.domain)) {
          const els = document.querySelectorAll(rule.selector);
          els.forEach(el => eradicateElement(el, 'custom-rule'));
        }
      } catch (e) {}
    });
  }

  /**
   * 9. Scroll Lock Breaker
   */
  function breakScrollLock() {
    if (!config.restoreScroll) return;

    const html = document.documentElement;
    const body = document.body;
    if (!html) return;

    LOCK_CLASSES.forEach(cls => {
      if (html.classList.contains(cls)) html.classList.remove(cls);
      if (body && body.classList.contains(cls)) body.classList.remove(cls);
    });

    if (html.style.overflow === 'hidden' || html.style.overflowY === 'hidden') {
      html.style.setProperty('overflow', 'auto', 'important');
      html.style.setProperty('overflow-y', 'auto', 'important');
    }
    if (body) {
      if (body.style.overflow === 'hidden' || body.style.overflowY === 'hidden') {
        body.style.setProperty('overflow', 'auto', 'important');
        body.style.setProperty('overflow-y', 'auto', 'important');
      }
      if (body.style.position === 'fixed') {
        body.style.setProperty('position', 'static', 'important');
      }
    }
  }

  /**
   * 10. Autoplay Video Management
   */
  function enforceAutoplayPolicy() {
    if (!config.stopAutoplay) return;
    try {
      const videos = document.querySelectorAll('video');
      videos.forEach(v => {
        if (v.autoplay && !v.paused && !v.dataset.bcUserPlayed) {
          v.pause();
          v.autoplay = false;
        }
        if (!v.dataset.bcListener) {
          v.dataset.bcListener = 'true';
          v.addEventListener('play', () => {
            v.dataset.bcUserPlayed = 'true';
          });
        }
      });
    } catch (e) {}
  }

  /**
   * 11. Element Zapper (Click-to-Kill with Memory)
   */
  function generateStableSelector(el) {
    if (!el || el === document.body || el === document.documentElement) return null;

    if (el.id && !/\d{4,}/.test(el.id)) {
      return `#${CSS.escape(el.id)}`;
    }

    const validClasses = Array.from(el.classList).filter(c =>
      !c.startsWith('browseclean') &&
      !/\d{4,}/.test(c) &&
      !c.includes(':')
    );

    const tagName = el.tagName.toLowerCase();

    if (validClasses.length > 0) {
      const classSelector = `${tagName}.${validClasses.slice(0, 2).map(c => CSS.escape(c)).join('.')}`;
      if (document.querySelectorAll(classSelector).length === 1) {
        return classSelector;
      }
    }

    let parent = el.parentElement;
    if (parent && parent !== document.body) {
      if (parent.id && !/\d{4,}/.test(parent.id)) {
        return `#${CSS.escape(parent.id)} > ${tagName}`;
      }
      const idx = Array.from(parent.children).indexOf(el) + 1;
      return `${parent.tagName.toLowerCase()} > ${tagName}:nth-child(${idx})`;
    }

    return tagName;
  }

  function startZapperMode() {
    if (isZapperActive) return;
    isZapperActive = true;

    // Create Zapper HUD Banner
    const banner = document.createElement('div');
    banner.id = 'browseclean-zapper-banner';
    const bannerText = document.createElement('span');
    bannerText.textContent = 'ZAPPER MODE \u2014 Hover and click any element to remove permanently.';
    const exitButton = document.createElement('button');
    exitButton.id = 'browseclean-zapper-exit';
    exitButton.textContent = 'Exit (Esc)';
    banner.appendChild(bannerText);
    banner.appendChild(exitButton);
    document.documentElement.appendChild(banner);

    let currentTarget = null;

    function onMouseOver(e) {
      if (e.target.closest('#browseclean-zapper-banner')) return;
      if (currentTarget) currentTarget.classList.remove('browseclean-zapper-hover');
      currentTarget = e.target;
      currentTarget.classList.add('browseclean-zapper-hover');
    }

    function onMouseOut(e) {
      if (e.target === currentTarget) {
        e.target.classList.remove('browseclean-zapper-hover');
        currentTarget = null;
      }
    }

    function onClick(e) {
      if (e.target.closest('#browseclean-zapper-banner')) return;
      e.preventDefault();
      e.stopPropagation();

      const target = currentTarget || e.target;
      if (target) {
        target.classList.remove('browseclean-zapper-hover');
        const selector = generateStableSelector(target);

        // Remove element immediately
        eradicateElement(target, 'zapped');

        // Persist to customSelectors
        if (selector) {
          chrome.storage.local.get(['settings'], (res) => {
            const baseLocal = (res && res.settings && typeof res.settings === 'object' && !Array.isArray(res.settings))
              ? Object.assign({}, res.settings)
              : {};
            const existingLocal = Array.isArray(baseLocal.customSelectors) ? baseLocal.customSelectors.slice() : [];
            const alreadyStored = existingLocal.some((r) => r && r.domain === currentHostname && r.selector === selector);
            if (!alreadyStored) {
              existingLocal.push({ domain: currentHostname, selector: selector });
            }
            baseLocal.customSelectors = existingLocal;
            chrome.storage.local.set({ settings: baseLocal });

            const existingActive = Array.isArray(config.customSelectors) ? config.customSelectors.slice() : [];
            if (!existingActive.some((r) => r && r.domain === currentHostname && r.selector === selector)) {
              existingActive.push({ domain: currentHostname, selector: selector });
            }
            config.customSelectors = existingActive;
          });
        }
      }

      exitZapperMode();
    }

    function onKeyDown(e) {
      if (e.key === 'Escape') {
        exitZapperMode();
      }
    }

    function exitZapperMode() {
      isZapperActive = false;
      if (currentTarget) currentTarget.classList.remove('browseclean-zapper-hover');
      document.removeEventListener('mouseover', onMouseOver, true);
      document.removeEventListener('mouseout', onMouseOut, true);
      document.removeEventListener('click', onClick, true);
      document.removeEventListener('keydown', onKeyDown, true);
      const b = document.getElementById('browseclean-zapper-banner');
      if (b) b.remove();
    }

    document.getElementById('browseclean-zapper-exit').addEventListener('click', exitZapperMode);
    document.addEventListener('mouseover', onMouseOver, true);
    document.addEventListener('mouseout', onMouseOut, true);
    document.addEventListener('click', onClick, true);
    document.addEventListener('keydown', onKeyDown, true);
  }

  /**
   * 12. Viewport Reclaim Engine (Sticky Header & Floating Bar Shrinker)
   */
  let viewportListenerAttached = false;
  function reclaimViewportRealEstate() {
    if (!config.reclaimViewport) {
      document.querySelectorAll('.browseclean-compact-header').forEach(el => el.classList.remove('browseclean-compact-header'));
      document.querySelectorAll('.browseclean-unstick').forEach(el => el.classList.remove('browseclean-unstick'));
      document.querySelectorAll('.browseclean-suppress-dock').forEach(el => el.classList.remove('browseclean-suppress-dock'));
      return;
    }

    const scrollY = window.scrollY || document.documentElement.scrollTop || 0;

    // Return to top: revert compressed headers so full hero navbar displays
    if (scrollY <= 60) {
      document.querySelectorAll('.browseclean-compact-header').forEach(el => el.classList.remove('browseclean-compact-header'));
      return;
    }

    if (scrollY > 160) {
      const candidates = document.querySelectorAll('header, [role="banner"], div[class*="header" i], div[class*="navbar" i], div[class*="nav-bar" i], div[class*="announcement" i], div[class*="promo-bar" i], div[class*="bottom-bar" i], div[class*="sticky" i], div[class*="floating" i]');
      candidates.forEach(el => {
        if (el.dataset.bcScrubbed || el.id === 'browseclean-zapper-banner') return;
        const style = window.getComputedStyle(el);
        const isSticky = style.position === 'fixed' || style.position === 'sticky';
        if (!isSticky) return;

        const rect = el.getBoundingClientRect();

        // 1. Un-stick secondary announcement ribbons & promo banners pinned to top
        if (rect.top <= 10 && rect.height > 20 && rect.height < 140) {
          const className = (el.className || '').toString().toLowerCase();
          const id = (el.id || '').toString().toLowerCase();
          const isRibbon = (
            className.includes('announcement') ||
            className.includes('promo') ||
            className.includes('notification') ||
            className.includes('top-bar') ||
            className.includes('banner') ||
            id.includes('announcement') ||
            id.includes('promo') ||
            id.includes('banner')
          ) && el.tagName !== 'HEADER' && el.tagName !== 'NAV';

          if (isRibbon && !el.classList.contains('browseclean-unstick')) {
            el.classList.add('browseclean-unstick');
          }
        }

        // 2. Shrink oversized primary sticky headers (>75px tall)
        if (rect.top <= 10 && rect.height > 75) {
          if (!el.classList.contains('browseclean-compact-header') && !el.classList.contains('browseclean-unstick')) {
            el.classList.add('browseclean-compact-header');
          }
        }

        // 3. Suppress floating bottom docks / install app bars
        if (rect.bottom >= window.innerHeight - 8 && rect.top > window.innerHeight * 0.65) {
          const className = (el.className || '').toString().toLowerCase();
          const id = (el.id || '').toString().toLowerCase();
          const isBottomDock = (
            className.includes('bottom') ||
            className.includes('footer') ||
            className.includes('dock') ||
            className.includes('share') ||
            className.includes('app-banner') ||
            id.includes('bottom') ||
            id.includes('footer') ||
            id.includes('dock')
          );
          if (isBottomDock && !el.classList.contains('browseclean-suppress-dock')) {
            el.classList.add('browseclean-suppress-dock');
          }
        }
      });
    }
  }

  function attachViewportReclaimListener() {
    if (viewportListenerAttached) return;
    viewportListenerAttached = true;
    let ticking = false;
    window.addEventListener('scroll', () => {
      if (!ticking) {
        window.requestAnimationFrame(() => {
          reclaimViewportRealEstate();
          ticking = false;
        });
        ticking = true;
      }
    }, { passive: true });
  }

  /**
   * 13. Session Replay & DOM Spy Neutralizer (Data Loss Prevention / DLP)
   */
  let dlpStubInjected = false;
  function syncMainWorldConfig() {
    try {
      window.dispatchEvent(new CustomEvent('__bc_config_sync', {
        detail: JSON.stringify({
          active: isCleanActive,
          blockSessionSpies: !!config.blockSessionSpies,
          antiTamperDlp: !!config.antiTamperDlp,
          blockWebRtcLeak: !!config.blockWebRtcLeak,
          uploadPasteDlp: !!config.uploadPasteDlp,
          linkSafetyShield: !!config.linkSafetyShield,
          antiClickjacking: !!config.antiClickjacking,
          antiFingerprintShield: !!config.antiFingerprintShield,
          sensorLockdownShield: !!config.sensorLockdownShield,
          dlpEnforcementMode: config.dlpEnforcementMode || 'block',
          dlpCustomPatterns: Array.isArray(config.dlpCustomPatterns) ? config.dlpCustomPatterns : [],
          whitelistedDomains: Array.isArray(config.whitelistedDomains) ? config.whitelistedDomains : []
        })
      }));
    } catch (e) {}
  }

  function injectDLPPageStubs() {
    if (dlpStubInjected || !config.blockSessionSpies) return;
    dlpStubInjected = true;
    syncMainWorldConfig();
  }

  function sweepSessionSpies() {
    if (!config.blockSessionSpies) return;
    injectDLPPageStubs();

    // 1. Remove tracking containers and iframes
    SESSION_SPY_CONTAINERS.forEach(sel => {
      try {
        const nodes = document.querySelectorAll(sel);
        nodes.forEach(n => eradicateElement(n, 'session-spy'));
      } catch (e) {}
    });

    // 2. Intercept and neutralize surveillance scripts in DOM
    try {
      const scripts = document.querySelectorAll('script[src]');
      scripts.forEach(s => {
        if (s.dataset.bcDlpScrubbed) return;
        const src = (s.src || '').toLowerCase();
        const isSpy = SESSION_SPY_DOMAINS.some(d => src.includes(d));
        if (isSpy) {
          s.dataset.bcDlpScrubbed = 'true';
          s.type = 'javascript/blocked';
          if (s.parentNode) s.parentNode.removeChild(s);
          blockedCount++;
          syncStats();
          logIntervention('session-spy', 'neutralized', src.split('?')[0]);
        }
      });
    } catch (e) {}
  }

  /**
   * Main World Anti-Tamper & Prototype Hardening (delegated to MV3 world: "MAIN" script)
   */
  function injectAntiTamperShield() {
    if (!config.antiTamperDlp) return;
    syncMainWorldConfig();
  }

  /**
   * Client-Side Form DLP (Data Loss Prevention) & Credential Guard
   * Shields sensitive inputs from unauthorized script scraping and synthetic reads
   */
  const SENSITIVE_INPUT_SELECTORS = [
    'input[type="password"]',
    'input[autocomplete*="password"]',
    'input[autocomplete*="cc-"]',
    'input[autocomplete*="credit-card"]',
    'input[name*="cvv" i]',
    'input[name*="cvc" i]',
    'input[name*="cardnumber" i]',
    'input[name*="ssn" i]',
    'input[id*="cvv" i]',
    'input[id*="cvc" i]',
    'input[id*="cardnumber" i]',
    'input[id*="ssn" i]',
    'input[data-sensitive="true"]'
  ];

  function enforceFormDLP() {
    if (!config.antiTamperDlp) return;
    injectAntiTamperShield();

    try {
      const sensitiveInputs = document.querySelectorAll(SENSITIVE_INPUT_SELECTORS.join(', '));
      sensitiveInputs.forEach(input => {
        if (input.dataset.bcDlpProtected === 'true') return;
        input.dataset.bcDlpProtected = 'true';

        // 1. Defend against synthetic event scraping (scripts dispatching fake input/change events to siphon values)
        const blockSyntheticReads = (e) => {
          if (e.isTrusted === false) {
            e.stopImmediatePropagation();
            e.preventDefault();
            blockedCount++;
            syncStats();
            logIntervention('dlp-shield', 'synthetic_scrape_blocked', input.name || input.id || input.type || 'credential_field');
          }
        };

        input.addEventListener('change', blockSyntheticReads, true);
        input.addEventListener('input', blockSyntheticReads, true);
        input.addEventListener('copy', () => {
          if (input.type === 'password' || (input.name && /cvv|cvc/i.test(input.name))) {
            logIntervention('dlp-shield', 'clipboard_read_prevented', input.name || input.type);
          }
        }, true);

        // Record initial field shielding in compliance log
        logIntervention('dlp-shield', 'input_protected', input.name || input.id || input.type || 'sensitive_field');
      });
    } catch (e) {}
  }

  /**
   * 15. WebRTC & Internal IP Leak Shield (Zero-Trust Network Defense)
   * Neutralizes STUN/ICE host candidate discovery to prevent local LAN IP disclosure (10.x, 192.168.x, 172.16-31.x)
   * and VPN bypass deanonymization.
   */
  const CONFERENCING_DOMAINS = [
    'meet.google.com',
    'zoom.us',
    'teams.microsoft.com',
    'webex.com',
    'discord.com',
    'slack.com',
    'chime.aws'
  ];

  let webrtcShieldInjected = false;
  function injectWebRtcShield() {
    if (webrtcShieldInjected || !config.blockWebRtcLeak) return;
    const isWhitelisted = (config.whitelistedDomains && config.whitelistedDomains.includes(currentHostname)) ||
                          CONFERENCING_DOMAINS.some(d => currentHostname === d || currentHostname.endsWith('.' + d));
    if (isWhitelisted) return;

    webrtcShieldInjected = true;
    syncMainWorldConfig();
  }

  // Intercept WebRTC IP leak neutralization events dispatched by page shield
  window.addEventListener('__bc_webrtc_intervention', (e) => {
    blockedCount++;
    syncStats();
    logIntervention('webrtc-shield', 'leak_blocked', e.detail || 'Neutralized private LAN/STUN ICE candidate');
  });

  // Intercept Shadow-AI network exfiltration (fetch/XHR/sendBeacon) events from MAIN world
  window.addEventListener('__bc_dlp_intervention', (e) => {
    try {
      const data = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
      if (!data || !data.matchLabel) return;
      handleDlpDetection(data.vector || 'network_fetch', data.matchLabel, data.extraInfo || currentHostname);
    } catch (err) {}
  });

  // Intercept deceptive window.open URI navigation blocks from MAIN world
  window.addEventListener('__bc_link_shield_event', (e) => {
    try {
      const data = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
      if (!data) return;
      blockedCount++;
      syncStats();
      logIntervention('linkShield', data.action || 'window_open_dangerous_uri', data.details || `Blocked unsafe popup URI on ${currentHostname || 'page'}`);
      showDlpToast(
        'BrowseClean Shield: Unsafe Popup URI Blocked',
        data.details || 'Blocked unsafe programmatic popup navigation.',
        true
      );
    } catch (err) {}
  });

  // Intercept browser fingerprinting defense events from MAIN world
  window.addEventListener('__bc_fingerprint_event', (e) => {
    try {
      const data = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
      if (!data) return;
      blockedCount++;
      syncStats();
      logIntervention('fingerprintShield', data.action || 'surface_hardened', data.details || `Normalized browser fingerprint surface on ${currentHostname || 'page'}`);
    } catch (err) {}
  });

  // Intercept Sensor, Peripheral & Hardware Lockdown events from MAIN world
  window.addEventListener('__bc_sensor_shield_event', (e) => {
    try {
      const data = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
      if (!data) return;
      blockedCount++;
      syncStats();
      logIntervention('sensorShield', data.action || 'sensor_access_blocked', data.details || `Blocked hardware/sensor API probe on ${currentHostname || 'page'}`);
      showDlpToast(
        'BrowseClean Shield: Hardware Sensor Access Blocked',
        data.details || 'Camera, geolocation, or USB/Bluetooth hardware request blocked by policy.',
        true
      );
    } catch (err) {}
  });

  /**
   * 16. Homoglyph & Punycode Phishing Detector (Anti-Spoofing Barrier)
   * Detects deceptive IDN Punycode domains (xn--), mixed-script homoglyphs,
   * and brand typosquatting targeting enterprise credentials.
   */
  const PROTECTED_BRANDS = [
    'google', 'microsoft', 'apple', 'amazon', 'paypal', 'github', 'gitlab',
    'facebook', 'netflix', 'twitter', 'linkedin', 'dropbox', 'adobe',
    'instagram', 'whatsapp', 'chase', 'wellsfargo', 'bankofamerica',
    'citibank', 'okta', 'salesforce', 'slack', 'coinbase', 'binance'
  ];

  const HOMOGLYPH_MAP = {
    '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
    '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
    '\u0501': 'd', '\u051B': 'q', '\u03BF': 'o', '\u03B1': 'a', '\u03C1': 'p',
    '\u03BD': 'v', '\u03C9': 'w', '0': 'o', '1': 'l'
  };

  function normalizeHomoglyphs(str) {
    let result = '';
    for (const char of str.toLowerCase()) {
      result += HOMOGLYPH_MAP[char] || char;
    }
    return result;
  }

  function detectPhishingSpoof(hostname) {
    if (!hostname || typeof hostname !== 'string') return null;
    const parts = hostname.toLowerCase().split('.').filter(Boolean);
    if (parts.length < 2) return null;

    // 1. Punycode internationalized domain names (IDN)
    if (hostname.includes('xn--')) {
      return {
        type: 'punycode_idn',
        reason: 'Punycode Internationalized Domain Name (IDN) detected'
      };
    }

    // 2. Check all non-TLD labels (catches subdomain impersonation like microsoft-sso.evil.com)
    const labels = parts.slice(0, -1);
    for (const label of labels) {
      const hasLatin = /[a-z]/.test(label);
      const hasCyrillicOrGreek = /[\u0400-\u04FF\u0370-\u03FF]/.test(label);
      if (hasLatin && hasCyrillicOrGreek) {
        return {
          type: 'mixed_script_homoglyph',
          reason: 'Deceptive mixed Latin and Cyrillic/Greek characters detected'
        };
      }

      const normalized = normalizeHomoglyphs(label);
      const matchedBrand = PROTECTED_BRANDS.find(b => normalized === b || normalized.includes(b));
      if (matchedBrand) {
        const isLegitBrandRoot = ['com', 'org', 'net', 'io', 'co.uk'].some((tld) =>
          hostname === `${matchedBrand}.${tld}` || hostname.endsWith(`.${matchedBrand}.${tld}`)
        );
        if (!isLegitBrandRoot && (hasCyrillicOrGreek || normalized !== label || parts[parts.length - 2] !== matchedBrand || label.includes(matchedBrand))) {
          return {
            type: 'brand_impersonation',
            reason: `Deceptive lookalike domain impersonating ${matchedBrand.toUpperCase()}`,
            target: matchedBrand
          };
        }
      }
    }

    return null;
  }

  let phishingBarrierActive = false;
  function renderSecurityBarrier(spoofInfo) {
    if (phishingBarrierActive || !config.blockPhishingSpoofs) return;
    if (document.getElementById('browseclean-phishing-barrier')) return;
    phishingBarrierActive = true;

    try {
      const barrier = document.createElement('div');
      barrier.id = 'browseclean-phishing-barrier';

      const card = document.createElement('div');
      card.className = 'bc-barrier-card';

      const tag = document.createElement('div');
      tag.className = 'bc-barrier-tag';
      tag.textContent = 'Security Alert: Deceptive Domain';

      const heading = document.createElement('h1');
      heading.className = 'bc-barrier-title';
      heading.textContent = 'Potential Phishing or Spoofing Attack Blocked';

      const desc = document.createElement('p');
      desc.className = 'bc-barrier-desc';
      desc.textContent = 'BrowseClean Zero-Trust engine detected that this site uses deceptive Punycode, mixed-script homoglyphs, or character substitutions mimicking a legitimate enterprise brand.';

      const meta = document.createElement('div');
      meta.className = 'bc-barrier-meta';

      const addMetaRow = (labelText, valueText) => {
        const row = document.createElement('div');
        const strong = document.createElement('strong');
        strong.textContent = `${labelText} `;
        const valSpan = document.createElement('span');
        valSpan.textContent = valueText;
        row.appendChild(strong);
        row.appendChild(valSpan);
        meta.appendChild(row);
      };
      addMetaRow('Host:', currentHostname || 'unknown');
      addMetaRow('Vector:', spoofInfo.reason || 'Suspicious domain signature');
      addMetaRow('Type:', spoofInfo.type || 'phishing');

      const actions = document.createElement('div');
      actions.className = 'bc-barrier-actions';

      const leaveBtn = document.createElement('button');
      leaveBtn.className = 'bc-barrier-btn-primary';
      leaveBtn.id = 'bc-barrier-leave-btn';
      leaveBtn.textContent = 'Leave Site (Recommended)';
      leaveBtn.addEventListener('click', () => {
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = 'about:blank';
        }
      });
      actions.appendChild(leaveBtn);

      if (!config.strictLockdownMode) {
        const bypassBtn = document.createElement('button');
        bypassBtn.className = 'bc-barrier-btn-secondary';
        bypassBtn.id = 'bc-barrier-bypass-btn';
        bypassBtn.textContent = 'Bypass Barrier';
        bypassBtn.addEventListener('click', () => {
          barrier.remove();
          phishingBarrierActive = false;
        });
        actions.appendChild(bypassBtn);
      }

      card.appendChild(tag);
      card.appendChild(heading);
      card.appendChild(desc);
      card.appendChild(meta);
      card.appendChild(actions);
      barrier.appendChild(card);

      (document.body || document.documentElement).appendChild(barrier);

      blockedCount++;
      syncStats();
      logIntervention('security', 'phishing_spoof_blocked', `${spoofInfo.type}: ${currentHostname}`);
    } catch (e) {}
  }

  function enforcePhishingDefense() {
    if (!config.blockPhishingSpoofs) return;
    if (config.strictLockdownMode) {
      const existingBypass = document.getElementById('bc-barrier-bypass-btn');
      if (existingBypass) existingBypass.remove();
    }
    const spoof = detectPhishingSpoof(currentHostname);
    if (spoof) {
      renderSecurityBarrier(spoof);
    }
  }

  /**
   * Main Pipeline execution
   */
  function executeSweep() {
    if (!isCleanActive) return;
    enforcePhishingDefense();
    sweepCookieWalls();
    sweepChatWidgets();
    sweepSurveys();
    sweepNotificationPrompts();
    sweepNewsletterModals();
    sweepPaywallBlurs();
    sweepAntiAdblockWalls();
    sweepLoginWalls();
    sweepSessionSpies();
    enforceFormDLP();
    injectWebRtcShield();
    sweepCustomSelectors();
    breakScrollLock();
    enforceAutoplayPolicy();
    enableSelectionAndCopy();
    attachUrlCleaner();
    attachClipboardDlp();
    attachExfiltrationDlp();
    attachDownloadRiskGuard();
    neutralizeCrossOriginOpener();
    hardenExternalLinkTargets();
    attachLinkSafetyShield();
    attachViewportReclaimListener();
    reclaimViewportRealEstate();
  }

  /**
   * Fast Debounced Mutation Observer
   */
  let scheduled = false;
  const observer = new MutationObserver(() => {
    if (!isCleanActive || scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      executeSweep();
      scheduled = false;
    });
  });

  /**
   * Engine Initialization
   */
  function startEngine() {
    chrome.runtime.sendMessage({ action: 'getEffectiveSettings' }, (response) => {
      if (chrome.runtime.lastError || !response || !response.settings) {
        // Fallback to local storage if background worker is starting
        chrome.storage.local.get(['settings'], (res) => {
          if (res && res.settings) {
            config = Object.assign(config, res.settings);
          }
          initializeEnginePipeline();
        });
        return;
      }

      config = Object.assign(config, response.settings);
      initializeEnginePipeline();
    });
  }

  // Immediate Synchronous Pre-Paint Bootstrap (Zero-FOUC Guarantee)
  function executePrepaintBootstrap() {
    try {
      const cachedWhitelist = sessionStorage.getItem('__bc_whitelisted');
      if (cachedWhitelist === 'true') {
        isCleanActive = false;
        return;
      }
    } catch(e) {}

    // Synchronously execute pre-paint defenses at document_start
    injectDLPPageStubs();
    injectAntiTamperShield();
    injectWebRtcShield();
    enforcePhishingDefense();

    if (typeof performance !== 'undefined' && performance.now) {
      prepaintMetrics.prepaintDurationMs = Math.round((performance.now() - prepaintMetrics.startTime) * 100) / 100;
    }
  }

  function initializeEnginePipeline() {
    if (isWhitelistedHost()) {
      isCleanActive = false;
      try { sessionStorage.setItem('__bc_whitelisted', 'true'); } catch(e) {}
      syncMainWorldConfig();
      return;
    }
    try { sessionStorage.removeItem('__bc_whitelisted'); } catch(e) {}

    syncMainWorldConfig();
    injectDLPPageStubs();
    injectAntiTamperShield();
    injectWebRtcShield();
    enforcePhishingDefense();
    executeSweep();

    const root = document.documentElement || document;
    observer.observe(root, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['class', 'style']
    });

    let sweeps = 0;
    const interval = setInterval(() => {
      executeSweep();
      sweeps++;
      if (sweeps > 20) clearInterval(interval);
    }, 500);
  }

  // Handle messages from popup / options
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.action === 'policyUpdated') {
      if (msg.settings) {
        config = Object.assign(config, msg.settings);
      }
      if (isWhitelistedHost()) {
        isCleanActive = false;
        try { sessionStorage.setItem('__bc_whitelisted', 'true'); } catch(e) {}
        syncMainWorldConfig();
      } else {
        isCleanActive = true;
        try { sessionStorage.removeItem('__bc_whitelisted'); } catch(e) {}
        syncMainWorldConfig();
        executeSweep();
      }
      sendResponse({ received: true });
      return true;
    }

    if (msg.action === 'getStatus') {
      if (prepaintMetrics.prepaintDurationMs === 0 && typeof performance !== 'undefined' && performance.now) {
        prepaintMetrics.prepaintDurationMs = Math.round((performance.now() - prepaintMetrics.startTime) * 100) / 100;
      }
      sendResponse({
        enabled: isCleanActive,
        domain: currentHostname,
        blockedCount: blockedCount,
        settings: config,
        prepaintMetrics: prepaintMetrics
      });
      return true;
    }

    if (msg.action === 'manualSweep') {
      executeSweep();
      sendResponse({ success: true, count: blockedCount });
      return true;
    }

    if (msg.action === 'startZapper') {
      startZapperMode();
      sendResponse({ success: true });
      return true;
    }

    if (msg.action === 'updateSettings') {
      config = Object.assign(config, msg.settings);
      const whitelisted = isWhitelistedHost();
      isCleanActive = !whitelisted;
      try {
        if (whitelisted) sessionStorage.setItem('__bc_whitelisted', 'true');
        else sessionStorage.removeItem('__bc_whitelisted');
      } catch(e) {}
      syncMainWorldConfig();
      if (isCleanActive) {
        executeSweep();
      }
      sendResponse({ success: true, enabled: isCleanActive });
      return true;
    }
  });

  executePrepaintBootstrap();
  startEngine();

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', executeSweep);
  }
})();
