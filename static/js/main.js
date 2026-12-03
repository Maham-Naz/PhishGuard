
/* ==========================================================================
   PHISHGUARD DETECTION ENGINE
   Rule-based heuristic analysis (pure functions, no DOM access).
   Every score is computed live from the exact text the user submits.
   ========================================================================== */

const TWO_LEVEL_TLDS = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.pk', 'org.pk', 'net.pk', 'edu.pk', 'gov.pk',
    'com.au', 'co.in', 'co.jp', 'com.br', 'co.za', 'com.tr', 'com.sa', 'com.eg', 'com.ng'
]);

const HIGH_ABUSE_TLDS = new Set([
    'xyz', 'top', 'club', 'icu', 'monster', 'click', 'buzz', 'tk', 'ml', 'ga', 'cf', 'gq',
    'cyou', 'sbs', 'cfd', 'rest', 'zip', 'mov', 'loan', 'win', 'bid', 'work'
]);
const MED_ABUSE_TLDS = new Set(['site', 'online', 'shop', 'live', 'link', 'vip', 'fit', 'cam', 'support']);

const SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'goo.gl', 'ow.ly', 'buff.ly',
    'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 't.ly'
]);

// Brand keyword -> its real domains. A brand name on any other domain is impersonation.
const BRANDS = {
    paypal: ['paypal.com'],
    google: ['google.com', 'gmail.com', 'youtube.com'],
    amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazonaws.com'],
    microsoft: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com', 'windows.com', 'azure.com'],
    apple: ['apple.com', 'icloud.com'],
    netflix: ['netflix.com'],
    facebook: ['facebook.com', 'fb.com', 'meta.com'],
    instagram: ['instagram.com'],
    whatsapp: ['whatsapp.com'],
    linkedin: ['linkedin.com'],
    dropbox: ['dropbox.com'],
    docusign: ['docusign.com', 'docusign.net'],
    dhl: ['dhl.com'],
    fedex: ['fedex.com'],
    ebay: ['ebay.com'],
    binance: ['binance.com'],
    coinbase: ['coinbase.com'],
    metamask: ['metamask.io'],
    chase: ['chase.com'],
    wellsfargo: ['wellsfargo.com'],
    bankofamerica: ['bankofamerica.com'],
    hsbc: ['hsbc.com'],
    irs: ['irs.gov'],
    easypaisa: ['easypaisa.com.pk'],
    jazzcash: ['jazzcash.com.pk']
};

const TRUSTED_DOMAINS = [
    'wikipedia.org', 'github.com', 'stackoverflow.com', 'mozilla.org', 'python.org', 'cloudflare.com',
    'bbc.co.uk', 'bbc.com', 'nytimes.com', 'uet.edu.pk', 'harvard.edu', 'mit.edu', 'who.int', 'w3.org',
    'npmjs.com', 'anthropic.com', 'claude.ai'
].concat(...Object.values(BRANDS));

const AFFIX = '(?:secure|my|login|verify|update|account|online|support|help|service|id|web|mail|billing|pay|team|center|alert)';
const BRAND_REGEX = {};
Object.keys(BRANDS).forEach(b => { BRAND_REGEX[b] = new RegExp(`^${AFFIX}?${b}${AFFIX}?\\d*$`); });

const HOST_KEYWORDS = ['login', 'signin', 'verify', 'verification', 'secure', 'security', 'account', 'update', 'confirm',
    'validate', 'restore', 'recover', 'unlock', 'suspend', 'billing', 'banking', 'wallet', 'password', 'authenticate', 'helpdesk'];
const PATH_KEYWORDS = ['login', 'signin', 'sign-in', 'verify', 'verification', 'account', 'update', 'password', 'confirm',
    'secure', 'wallet', 'recover', 'billing', 'payment', 'auth', 'credential', 'validate', 'unlock', 'restore'];
const SENSITIVE_PATH_RE = /(^|[\/\-_.?=&])(seed|mnemonic|private-?key|cvv|ssn|otp|passphrase|recovery-?phrase)([\/\-_.?=&]|$)/i;
const EXEC_EXT_RE = /\.(exe|scr|bat|cmd|msi|apk|jar|vbs|iso|docm|xlsm|pptm)(\?|#|$)/i;

/* ---------- helpers ---------- */
function isIpv4(h) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(h); }

function registrableDomain(host) {
    if (isIpv4(host) || host.startsWith('[')) return host;
    const labels = host.split('.');
    if (labels.length <= 2) return host;
    const last2 = labels.slice(-2).join('.');
    return TWO_LEVEL_TLDS.has(last2) ? labels.slice(-3).join('.') : last2;
}

function hostMatches(host, domains) {
    return domains.some(d => host === d || host.endsWith('.' + d));
}

function normalizeLeet(s) {
    return s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a')
        .replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's');
}

function classify(score) {
    if (score >= 60) return { pred: 'Phishing', level: 'High Risk' };
    if (score >= 35) return { pred: 'Suspicious', level: 'Medium Risk' };
    return { pred: 'Legitimate', level: 'Low Risk' };
}

function sevFromScore(s) { return s >= 60 ? 'CRITICAL' : s >= 35 ? 'HIGH' : 'MEDIUM'; }

/* ---------- URL parsing ---------- */
function parseUrlInput(raw) {
    const s = String(raw || '').trim().replace(/\s+/g, '%20');
    if (!s) return { error: 'Please enter a URL.' };
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(s);
    if (scheme && /^(javascript|data|vbscript|file)$/i.test(scheme[1])) {
        return { dangerousScheme: scheme[1].toLowerCase() };
    }
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
    let u;
    try { u = new URL(hasScheme ? s : 'http://' + s); } catch (e) { return { error: 'This does not look like a valid URL.' }; }
    const host = u.hostname.toLowerCase();
    const ip = isIpv4(host) || host.startsWith('[');
    if (!ip && !host.includes('.') && host !== 'localhost') {
        return { error: 'Enter a full web address, e.g. https://example.com/page' };
    }
    return { u, host, ip, hasScheme };
}

/* ---------- URL scoring ---------- */
function scoreUrl(raw) {
    const p = parseUrlInput(raw);
    if (p.error) return { error: p.error };

    const indicators = [];
    let total = 0;
    const add = (type, severity, description, weight) => {
        indicators.push({ type, severity, description, weight });
        total += weight;
    };

    if (p.dangerousScheme) {
        add('Dangerous URL Scheme', 'CRITICAL', `The "${p.dangerousScheme}:" scheme runs code or embeds content instead of opening a website.`, 80);
        const sc = Math.min(99, total);
        return { score: sc, indicators, host: '', ...classify(sc) };
    }

    const { u, host, ip, hasScheme } = p;
    const reg = registrableDomain(host);
    const path = decodeSafe(u.pathname);
    const pathAndQuery = (path + ' ' + decodeSafe(u.search)).toLowerCase();
    const tld = host.split('.').pop();
    const hasUserinfo = !!(u.username || u.password);

    if (!hasScheme) {
        indicators.push({ type: 'No Protocol Given', severity: 'INFO', description: 'No http:// or https:// was typed, so HTTP was assumed for analysis. The HTTPS check was skipped.', weight: 0 });
    } else if (u.protocol === 'http:') {
        add('Missing SSL/TLS Encryption', 'LOW', 'Plain HTTP connection: data is sent without encryption and the site identity is not verified.', 8);
    }

    if (ip) {
        add('Raw IP Address Host', 'CRITICAL', `URL points to ${host} instead of a registered domain name. Legitimate services almost never do this.`, 45);
    }
    if (hasUserinfo) {
        add('Credentials Obfuscation (@ symbol)', 'CRITICAL', 'Text before the "@" is ignored by the browser, so the real destination is the host after it. Attackers use this to fake a trusted name.', 35);
    }
    if (host.includes('xn--')) {
        add('Punycode / Homograph Domain', 'HIGH', 'Domain uses internationalised characters that can imitate a trusted brand visually.', 20);
    }
    if (HIGH_ABUSE_TLDS.has(tld)) {
        add('High-Abuse Top-Level Domain', 'HIGH', `The ".${tld}" TLD is heavily associated with disposable phishing domains.`, 30);
    } else if (MED_ABUSE_TLDS.has(tld)) {
        add('Frequently Abused TLD', 'MEDIUM', `The ".${tld}" TLD is cheap and often abused, though also used legitimately.`, 12);
    }
    if (SHORTENERS.has(host)) {
        add('URL Shortener', 'HIGH', 'Shortened link hides the real destination, so it cannot be judged from the URL alone.', 35);
    }

    // Brand impersonation
    let brandHit = null;
    if (!ip) {
        for (const brand of Object.keys(BRANDS)) {
            if (hostMatches(host, BRANDS[brand])) continue;
            for (const token of host.split(/[.\-]/)) {
                if (BRAND_REGEX[brand].test(token)) { brandHit = { brand, typo: false }; break; }
                if (BRAND_REGEX[brand].test(normalizeLeet(token))) { brandHit = { brand, typo: true }; break; }
            }
            if (brandHit) break;
        }
    }
    if (brandHit) {
        if (brandHit.typo) {
            add('Typosquatting (Look-alike Brand)', 'CRITICAL', `Host imitates "${brandHit.brand}" using digit/character substitution, but its real domain is ${reg}.`, 40);
        } else {
            add('Brand Impersonation', 'CRITICAL', `"${brandHit.brand}" appears in the host name, but the real domain is ${reg}, not an official ${brandHit.brand} domain.`, 35);
        }
    } else {
        for (const brand of Object.keys(BRANDS)) {
            if (!hostMatches(host, BRANDS[brand]) && new RegExp(`(^|[^a-z])${brand}([^a-z]|$)`).test(pathAndQuery)) {
                add('Brand Name in URL Path', 'MEDIUM', `"${brand}" appears in the path of an unrelated domain (${reg}).`, 15);
                break;
            }
        }
    }

    // Host & path keywords
    const hostKw = HOST_KEYWORDS.filter(k => host.includes(k));
    if (hostKw.length >= 3) add('Many Sensitive Keywords in Host', 'HIGH', `Host contains: ${hostKw.join(', ')}.`, 35);
    else if (hostKw.length === 2) add('Sensitive Keywords in Host', 'HIGH', `Host contains: ${hostKw.join(', ')}.`, 22);
    else if (hostKw.length === 1) add('Sensitive Keyword in Host', 'MEDIUM', `Host contains "${hostKw[0]}".`, 10);

    const pathKw = PATH_KEYWORDS.filter(k => pathAndQuery.includes(k));
    if (pathKw.length >= 3) add('Many Authentication Keywords in Path', 'MEDIUM', `Path/query contains: ${pathKw.join(', ')}.`, 15);
    else if (pathKw.length >= 1) add('Authentication Keyword in Path', 'LOW', `Path/query contains: ${pathKw.join(', ')}.`, 8);

    if (SENSITIVE_PATH_RE.test(path)) {
        add('Requests Highly Sensitive Data', 'CRITICAL', 'Path refers to seed phrases, private keys, OTPs, CVV or SSN. Real sites never ask for these via a link.', 20);
    }
    if (/[?&](url|redirect|redir|next|goto|return|continue)=https?/i.test(u.search)) {
        add('Redirect Parameter to External URL', 'MEDIUM', 'Query string forwards the visitor to another URL (open-redirect pattern).', 10);
    }
    if (EXEC_EXT_RE.test(u.pathname)) {
        add('Executable / Macro File Download', 'HIGH', 'URL points to a file type commonly used to deliver malware.', 18);
    }

    // Structure
    if (!ip) {
        const subCount = Math.max(0, host.split('.').length - reg.split('.').length);
        if (subCount >= 3) add('Excessive Subdomains', 'MEDIUM', `${subCount} subdomain levels used to bury the real domain.`, 15);
        else if (subCount === 2) add('Multiple Subdomains', 'LOW', `${subCount} subdomain levels before ${reg}.`, 8);

        const hy = (host.match(/-/g) || []).length;
        if (hy >= 3) add('Many Hyphens in Host', 'MEDIUM', `Host contains ${hy} hyphens, typical of generated phishing domains.`, 14);
        else if (hy === 2) add('Hyphenated Host', 'LOW', 'Host contains 2 hyphens.', 8);

        const digitRatio = (host.replace(/[^0-9]/g, '').length) / host.length;
        if (digitRatio > 0.3) add('Digit-Heavy Host', 'LOW', 'Unusually high share of digits in the host name.', 8);
        if (host.length > 30) add('Very Long Host Name', 'LOW', `Host is ${host.length} characters long.`, 6);
    }
    if (u.port && !['80', '443'].includes(u.port)) {
        add('Non-Standard Port', 'MEDIUM', `Connects on port ${u.port} instead of a normal web port.`, 12);
    }
    const full = String(raw).trim();
    if (full.length > 100) add('Very Long URL', 'LOW', `URL is ${full.length} characters long.`, 8);
    else if (full.length > 75) add('Long URL', 'LOW', `URL is ${full.length} characters long.`, 4);
    if ((full.match(/%[0-9a-f]{2}/gi) || []).length >= 5) add('Heavy Percent-Encoding', 'LOW', 'Many %XX sequences, often used to hide keywords.', 6);
    if (/\/\//.test(u.pathname)) add('Double Slash in Path', 'LOW', 'Unusual "//" inside the path.', 5);

    // Trusted domain: strong discount, but never when the @ trick is used
    if (!hasUserinfo && hostMatches(host, TRUSTED_DOMAINS)) {
        const kept = indicators.filter(i => i.severity === 'INFO');
        indicators.length = 0;
        kept.forEach(i => indicators.push(i));
        indicators.push({ type: 'Known Reputable Domain', severity: 'INFO', description: `${reg} is on the built-in list of well-known domains. (User-generated subpages on trusted sites can still host abuse.)`, weight: 0 });
        total = Math.round(total * 0.1);
    }

    const score = Math.min(99, Math.max(0, total));
    if (!indicators.some(i => i.weight > 0 || i.type === 'Known Reputable Domain')) {
        indicators.push({ type: 'No Phishing Indicators Found', severity: 'INFO', description: 'None of the URL structure, domain or keyword checks were triggered.', weight: 0 });
    }
    indicators.sort((a, b) => b.weight - a.weight);
    return { score, indicators, host, reg, ...classify(score) };
}

function decodeSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

/* ---------- public URL analyser ---------- */
function analyzeUrl(raw) {
    const r = scoreUrl(raw);
    if (r.error) return { error: r.error };
    return buildResult('url', String(raw).trim(), r.score, r.indicators, 'Rule-Based URL Heuristic Engine');
}

/* ---------- Email rules ---------- */
const SENS = '(?:password|passcode|pin(?: code| number)?|otp|one[- ]time (?:code|password|pin)|cvv|cvc|security code|card number|credit card|debit card|bank account(?: number| details| information)?|account number|routing number|ssn|social security(?: number)?|seed phrase|recovery phrase|private key|login credentials|username and password)';

const EMAIL_RULES = {
    urgency: /\b(urgent(?:ly)?|immediate(?:ly)?|act now|as soon as possible|asap|right away|final (?:notice|warning|reminder)|last (?:chance|warning)|within (?:the next )?\d+ ?(?:hours?|hrs?|days?|minutes?)|expires? (?:today|soon|in \d+)|before it'?s too late)\b/gi,
    threat: /\b(?:(?:account|access|card|service|profile)\b[^.\n]{0,40}\b(?:suspended|suspension|terminated|locked|limited|disabled|deactivated|closed|restricted|blocked)|unauthori[sz]ed (?:access|login|activity|transaction)|suspicious (?:activity|login|sign-?in)|permanent(?:ly)? (?:closed|terminated|deleted|banned)|will be (?:suspended|terminated|closed|deleted))\b/gi,
    credReq: new RegExp(`\\b(?:enter|submit|provide|send|share|reply with|confirm|verify|update|reset|re-?enter|give us|type)\\b[^.\\n]{0,60}\\b${SENS}\\b`, 'gi'),
    credMention: new RegExp(`\\b${SENS}\\b`, 'gi'),
    verifyPretext: /\b(?:verify|confirm|validate|update|restore|re-?activate|secure) (?:your|the) (?:account|identity|information|details|billing|payment|profile|login|direct deposit)\b|\bupdate your account\b|\bdirect deposit (?:verification|form|details)\b/gi,
    finance: /\b(?:wire transfer|bank transfer|western union|moneygram|gift ?cards?|itunes card|google play card|bitcoin|btc|crypto(?:currency)?|usdt|process (?:a |the )?(?:confidential )?(?:wire|transfer|payment)|send (?:the )?(?:money|funds|payment))\b/gi,
    prize: /\b(?:you (?:have )?won|winner|congratulations|lottery|jackpot|claim your|unclaimed (?:federal )?(?:refund|funds|prize|inheritance)|tax refund|eligible for (?:a )?refund|inheritance|beneficiary)\b/gi,
    greeting: /\bdear (?:customer|user|client|member|account holder|valued (?:customer|member)|sir\/madam|friend|beneficiary)\b/gi,
    secrecy: /\b(?:keep (?:this|it)(?: strictly)? (?:confidential|secret|private|between us)|strictly confidential|confidential (?:wire|transfer|payment|matter|request)|do not (?:tell|discuss)|cannot take calls|can'?t take calls)\b/gi,
    authority: /\b(?:ceo|cfo|chief executive|managing director|executive office|board meeting|hr department|it (?:support|helpdesk|department)|irs|internal revenue|customs|tax authority|fbr)\b/gi,
    clickLure: /\b(?:click (?:here|the link|below)|follow (?:this|the) link|tap (?:here|the link))\b/gi,
    attachment: /\b(?:enable (?:macros|content)|[\w\-]+\.(?:exe|scr|bat|cmd|vbs|jar|msi|apk|iso|docm|xlsm|pptm|zip|rar))\b/gi
};

function findMatches(re, text) {
    re.lastIndex = 0;
    const out = [];
    const seen = new Set();
    for (const m of text.matchAll(re)) {
        const v = m[0].trim().replace(/\s+/g, ' ').slice(0, 70);
        const k = v.toLowerCase();
        if (!seen.has(k)) { seen.add(k); out.push(v); }
        if (out.length >= 3) break;
    }
    return out;
}

function extractUrls(text) {
    const tlds = [...HIGH_ABUSE_TLDS, ...MED_ABUSE_TLDS].join('|');
    const re = new RegExp(`\\b(?:https?:\\/\\/|www\\.)[^\\s<>"'\`)\\]]+|\\b(?:[a-z0-9-]+\\.)+(?:${tlds})\\b(?:\\/[^\\s<>"'\`)\\]]*)?`, 'gi');
    const found = [];
    for (const m of text.matchAll(re)) {
        const cleaned = m[0].replace(/[.,;:!?]+$/, '');
        if (!found.includes(cleaned)) found.push(cleaned);
        if (found.length >= 5) break;
    }
    return found;
}

/* ---------- Email scoring ---------- */
function analyzeEmail(rawText) {
    const text = String(rawText || '').trim();
    if (text.length < 10) return { error: 'Please paste a longer email (at least 10 characters).' };

    const indicators = [];
    let total = 0;
    const flags = {};
    const add = (key, type, severity, description, weight) => {
        indicators.push({ type, severity, description, weight });
        total += weight;
        if (key) flags[key] = true;
    };
    const quote = arr => arr.map(m => `"${m}"`).join(', ');

    let m = findMatches(EMAIL_RULES.urgency, text);
    if (m.length) add('urgency', 'Artificial Time Urgency', 'HIGH', `Pressure language pushing a rushed decision: ${quote(m)}.`, 15);

    m = findMatches(EMAIL_RULES.threat, text);
    if (m.length) add('threat', 'Account Threat / Suspension Warning', 'HIGH', `Threatens loss of access: ${quote(m)}.`, 25);

    m = findMatches(EMAIL_RULES.credReq, text);
    if (m.length) {
        add('cred', 'Sensitive Credential Request', 'CRITICAL', `Asks you to hand over secrets: ${quote(m)}. Legitimate companies never request these by email.`, 35);
    } else {
        m = findMatches(EMAIL_RULES.credMention, text);
        if (m.length) add(null, 'Sensitive Data Mentioned', 'LOW', `Mentions sensitive terms: ${quote(m)}.`, 10);
    }

    m = findMatches(EMAIL_RULES.verifyPretext, text);
    if (m.length) add('verify', 'Account Verification Pretext', 'HIGH', `Common phishing pretext: ${quote(m)}.`, 25);

    m = findMatches(EMAIL_RULES.finance, text);
    if (m.length) add('finance', 'Payment / Transfer Request', 'HIGH', `Requests irregular payment methods: ${quote(m)}.`, 30);

    m = findMatches(EMAIL_RULES.prize, text);
    if (m.length) add('prize', 'Prize / Refund Lure', 'HIGH', `Promises unearned money: ${quote(m)}.`, 30);

    m = findMatches(EMAIL_RULES.greeting, text);
    if (m.length) add(null, 'Generic Greeting', 'LOW', `Impersonal opening: ${quote(m)}. Real providers usually use your name.`, 8);

    m = findMatches(EMAIL_RULES.secrecy, text);
    if (m.length) add('secrecy', 'Secrecy / Isolation Tactic', 'MEDIUM', `Discourages verification: ${quote(m)}.`, 15);

    m = findMatches(EMAIL_RULES.attachment, text);
    if (m.length) add(null, 'Risky Attachment / Macro Request', 'HIGH', `Mentions risky file or macro prompt: ${quote(m)}.`, 20);

    m = findMatches(EMAIL_RULES.clickLure, text);
    if (m.length) add(null, 'Click-Through Lure', 'LOW', `Pushes you to follow a link: ${quote(m)}.`, 8);

    // Links inside the email, each scored by the URL engine
    const urls = extractUrls(text);
    const scored = urls.map(raw => ({ raw, r: scoreUrl(raw) })).filter(x => !x.r.error);
    if (scored.length) {
        const worst = scored.reduce((a, b) => (b.r.score > a.r.score ? b : a));
        if (worst.r.score >= 20) {
            add('link', 'Suspicious Link Detected', sevFromScore(worst.r.score),
                `Link "${worst.raw.slice(0, 80)}" scored ${worst.r.score}/100 in the URL engine (${worst.r.indicators.filter(i => i.weight > 0).slice(0, 3).map(i => i.type).join('; ')}).`,
                Math.min(40, Math.round(worst.r.score * 0.5)));
        }
        for (const brand of Object.keys(BRANDS)) {
            if (new RegExp(`\\b${brand}\\b`, 'i').test(text)) {
                const bad = scored.find(x => x.r.host && !hostMatches(x.r.host, BRANDS[brand]) && !hostMatches(x.r.host, TRUSTED_DOMAINS));
                if (bad) {
                    add('mismatch', 'Brand / Link Mismatch', 'HIGH', `Email mentions "${brand}" but links to ${bad.r.reg || bad.r.host}, which is not an official ${brand} domain.`, 20);
                    break;
                }
            }
        }
    }

    // Combination rules
    if (flags.urgency && (flags.cred || flags.verify || flags.finance)) {
        add(null, 'Urgency Combined With Sensitive Request', 'HIGH', 'Time pressure together with a request for credentials or money is the classic phishing pattern.', 10);
    }
    m = findMatches(EMAIL_RULES.authority, text);
    if (m.length && (flags.finance || flags.prize)) {
        add(null, 'Authority Impersonation + Money Request', 'HIGH', `Claims authority (${quote(m)}) while asking for or promising money (business-email-compromise pattern).`, 15);
    }

    // Style signals
    const letters = text.replace(/[^a-zA-Z]/g, '');
    const upperRatio = letters.length > 30 ? (text.replace(/[^A-Z]/g, '').length / letters.length) : 0;
    if (upperRatio > 0.35) add(null, 'Excessive Capital Letters', 'LOW', `${Math.round(upperRatio * 100)}% of letters are capitals (shouting style).`, 6);
    if ((text.match(/!/g) || []).length >= 3) add(null, 'Excessive Exclamation Marks', 'LOW', 'Three or more exclamation marks.', 5);

    // Mitigation: every link points to a well-known domain
    if (scored.length && scored.every(x => x.r.host && hostMatches(x.r.host, TRUSTED_DOMAINS)) && total > 0) {
        const cut = Math.round(total * 0.3);
        total -= cut;
        indicators.push({ type: 'All Links Point to Known Domains', severity: 'INFO', description: 'Every link in the email goes to a well-known reputable domain, which lowers the risk score.', weight: 0 });
    }

    const score = Math.min(99, Math.max(0, total));
    if (!indicators.some(i => i.weight > 0)) {
        indicators.push({ type: 'No Phishing Indicators Found', severity: 'INFO', description: 'No urgency, credential requests, payment lures or suspicious links were detected.', weight: 0 });
    }
    indicators.sort((a, b) => b.weight - a.weight);
    return buildResult('email', text, score, indicators, 'Rule-Based Email Language Heuristic Engine');
}

/* ---------- result builder ---------- */
function buildResult(type, input, score, indicators, engine) {
    const c = classify(score);
    const noun = type === 'url' ? 'link' : 'email';
    const recs = {
        'Phishing': type === 'url'
            ? 'DO NOT OPEN THIS LINK or enter any credentials. If it arrived by message or email, delete it and report it to your IT/security team.'
            : 'DANGER: this email shows strong phishing signs. Do not click links, open attachments, send money or reply with any personal data. Report and delete it.',
        'Suspicious': `This ${noun} has several warning signs. Do not enter credentials or payment details. Verify through the organisation's official website or app (typed manually) before acting.`,
        'Legitimate': `No significant phishing indicators were found in this ${noun}. This is a heuristic check only, so stay cautious with unexpected requests.`
    };
    return {
        type,
        input,
        prediction: c.pred,
        risk_percentage: score.toFixed(1),
        risk_level: c.level,
        signals: indicators.filter(i => i.weight > 0).length,
        indicators,
        model_used: engine,
        recommendation: recs[c.pred]
    };
}

/* ==========================================================================
   BUILT-IN SELF-TEST (small hand-labelled sample sets, results computed live)
   ========================================================================== */
const SELF_TEST = {
    urls: [
        { input: 'https://www.google.com/search?q=phishing+awareness', phishing: false },
        { input: 'https://github.com/torvalds/linux', phishing: false },
        { input: 'https://en.wikipedia.org/wiki/Phishing', phishing: false },
        { input: 'https://www.microsoft.com/en-us/security', phishing: false },
        { input: 'https://stackoverflow.com/questions/tagged/javascript', phishing: false },
        { input: 'https://www.uet.edu.pk/home/index.php', phishing: false },
        { input: 'https://my-small-business.com/login', phishing: false },
        { input: 'https://www.bbc.co.uk/news', phishing: false },
        { input: 'https://docs.python.org/3/library/re.html', phishing: false },
        { input: 'https://mail.google.com/mail/u/0/#inbox', phishing: false },
        { input: 'http://192.168.1.10/paypal-verify/account-update.php?id=9421', phishing: true },
        { input: 'http://paypal.com.account-verification-service.top/signin', phishing: true },
        { input: 'http://wallet-validation-restore.monster/connect/seed-phrase', phishing: true },
        { input: 'http://secure-login.paypa1-verify.top/signin', phishing: true },
        { input: 'https://bit.ly/3xFakeLink', phishing: true },
        { input: 'http://user@bankofamerica.com@malicious-site.click/login', phishing: true },
        { input: 'http://amazon-account-update.xyz/login?session=88213', phishing: true },
        { input: 'http://microsoft-365-password-reset.icu/secure/signin', phishing: true },
        { input: 'https://netflix-billing-support.com/update-payment', phishing: true },
        { input: 'http://apple-id-locked.verify-now.site/unlock.php', phishing: true },
        // Harder cases written to stress the engine
        { input: 'https://docs-google-share.com/d/1AbC/view', phishing: true },
        { input: 'https://login.microsoftonline.com.evil-redirect.net/common/oauth2', phishing: true },
        { input: 'https://dhl-parcel-tracking.com/track?id=123456', phishing: true },
        { input: 'https://sites.google.com/view/free-gift-claim', phishing: true },
        { input: 'https://www.amazon.com/ap/signin?openid.return_to=https%3A%2F%2Fwww.amazon.com%2F', phishing: false },
        { input: 'https://secure.bankalfalah.com/login', phishing: false },
        { input: 'https://account.proton.me/login', phishing: false },
        { input: 'https://shop.example-store.co/checkout/payment', phishing: false }
    ],
    emails: [
        { input: 'Hi Alex, please find attached the weekly sprint summary. Let us catch up tomorrow at 10:30 AM to discuss the API migration. Best regards, Sarah', phishing: false },
        { input: 'Your order #48213 has shipped and will arrive on Thursday. You can track it from your account dashboard.', phishing: false },
        { input: 'Reminder: the Computer Networks project demo is on Monday at 10 AM. Please upload your slides to the shared drive before then. Thanks, Ayesha', phishing: false },
        { input: 'Urgent: the meeting has moved to 3 PM in room B12. Please confirm your attendance with the team lead.', phishing: false },
        { input: 'Hi, your Amazon order has shipped. Track it here: https://www.amazon.com/gp/your-account/order-details. Thanks for shopping with us.', phishing: false },
        { input: 'Dear Customer, your monthly newsletter is ready. Read it at https://www.wikipedia.org/ and tell us what topics you would like next month.', phishing: false },
        { input: 'We received a request to reset your password. If this was you, use the link below. If not, ignore this message. https://accounts.google.com/signin/recovery', phishing: false },
        { input: 'URGENT: Your PayPal account has been limited due to suspicious unauthorized access. Submit your debit card number and PIN immediately to restore access within 24 hours: http://paypal-resolution-center.top/auth/verify', phishing: true },
        { input: 'From: Executive Office. Subject: Urgent Wire Assistance. I am in a board meeting and cannot take calls. Immediately process a confidential wire transfer of $45,000 to our vendor and send the slip.', phishing: true },
        { input: 'IRS Notification: you have an unclaimed federal refund of $1,450.00. Complete the direct deposit verification form here: http://irs-refund-portal.xyz/claim', phishing: true },
        { input: 'Congratulations! You have won $50,000 in our lottery. To claim your prize, reply with your full name, bank account number and password at http://claim-prize.xyz', phishing: true },
        { input: 'Hello, I am travelling and need a favour. Please buy 5 gift cards worth $200 each and send me the codes right away. Keep this between us.', phishing: true },
        { input: 'Dear user, your Netflix account has been suspended due to a billing problem. Update your password and credit card details within 24 hours at http://netflix-billing-update.top/login or it will be terminated.', phishing: true },
        { input: 'Please update your account details so we can process your salary this month: http://hr-payroll-portal.click/update', phishing: true },
        // Harder cases written to stress the engine
        { input: "Hi, I'm stuck at the airport and my card was declined. Can you help me out and I'll pay you back tonight? Reply ASAP.", phishing: true },
        { input: 'Your parcel could not be delivered. Reschedule here: http://parcel-redelivery.top/DHL', phishing: true },
        { input: 'We noticed an unusual sign-in on your Microsoft account. Review the activity: https://microsoft-security-alert.online/review', phishing: true },
        { input: 'Invoice attached: Invoice_8841.docm. Please enable macros to view the document.', phishing: true },
        { input: 'Your password was changed successfully. If you did not do this, contact support immediately.', phishing: false },
        { input: 'Security alert: new sign-in to your Google account from Chrome on Windows. If this was you, no action is needed. https://myaccount.google.com/notifications', phishing: false },
        { input: 'Final reminder: assignment submission closes within 24 hours. Please submit on the LMS before the deadline.', phishing: false }
    ]
};

function runSelfTest() {
    const evalSet = (items, fn) => {
        let tp = 0, fp = 0, tn = 0, fn_ = 0;
        const rows = items.map(it => {
            const r = fn(it.input);
            const score = parseFloat(r.risk_percentage);
            const flagged = score >= 35;
            if (it.phishing && flagged) tp++;
            else if (it.phishing && !flagged) fn_++;
            else if (!it.phishing && flagged) fp++;
            else tn++;
            return { input: it.input, expected: it.phishing ? 'Phishing' : 'Legitimate', predicted: r.prediction, score, ok: it.phishing === flagged };
        });
        const n = items.length;
        const acc = (tp + tn) / n;
        const prec = tp + fp ? tp / (tp + fp) : 0;
        const rec = tp + fn_ ? tp / (tp + fn_) : 0;
        const f1 = prec + rec ? (2 * prec * rec) / (prec + rec) : 0;
        return { n, tp, fp, tn, fn: fn_, acc, prec, rec, f1, rows };
    };
    return { url: evalSet(SELF_TEST.urls, analyzeUrl), email: evalSet(SELF_TEST.emails, analyzeEmail) };
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = { analyzeUrl, analyzeEmail, runSelfTest, scoreUrl, SELF_TEST };
}

/* ==========================================================================
   UI LAYER (DOM, history, charts). All numbers shown come from real scans.
   ========================================================================== */
const STORAGE_KEY = 'phishguard_scans_v3';   // fresh history starts at zero; new scans are saved here
const MAX_HISTORY = 200;

function esc(v) {
    return String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function loadHistory() {
    try {
        const raw = JSON.parse(localStorage.getItem(STORAGE_KEY));
        return Array.isArray(raw) ? raw : [];
    } catch (e) { return []; }
}
function persistHistory() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(scansHistory)); }
    catch (e) { showAlert('Could not save history (browser storage is full or blocked).', 'warning'); }
}

let scansHistory = loadHistory();
let currentResult = null;
let riskChartInstance = null;
let adminChartInstance = null;

/* ---------- small helpers ---------- */
function showAlert(message, type = 'danger') {
    const box = document.getElementById('alertContainer');
    if (!box) return;
    const el = document.createElement('div');
    el.className = `alert alert-${type} alert-dismissible fade show shadow`;
    el.setAttribute('role', 'alert');
    el.innerHTML = `${esc(message)}<button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>`;
    box.appendChild(el);
    setTimeout(() => el.remove(), 9000);
}

function truncate(s, n = 48) { return s.length > n ? s.slice(0, n) + '…' : s; }
function oneLine(s) { return s.replace(/\s+/g, ' ').trim(); }
function fmtTime(ts) { return new Date(ts).toLocaleString(); }
function scoreClass(score) { return score >= 60 ? 'text-danger' : score >= 35 ? 'text-warning' : 'text-success'; }
function levelBadgeClass(level) { return level === 'High Risk' ? 'badge-high-risk' : level === 'Medium Risk' ? 'badge-med-risk' : 'badge-low-risk'; }
function predBadge(pred) {
    if (pred === 'Phishing') return '<span class="badge-phishing">Phishing</span>';
    if (pred === 'Suspicious') return '<span class="badge-suspicious">Suspicious</span>';
    return '<span class="badge-legitimate">Legitimate</span>';
}
function sevBadgeClass(sev) {
    return sev === 'CRITICAL' ? 'bg-danger text-white' : sev === 'HIGH' ? 'bg-warning text-dark'
        : sev === 'MEDIUM' ? 'bg-info text-dark' : 'bg-secondary text-white';
}
function setText(id, value) { const el = document.getElementById(id); if (el) el.textContent = value; }
function avg(arr) { return arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : 0; }

/* ---------- navigation ---------- */
function switchView(viewName) {
    document.querySelectorAll('.app-view').forEach(v => v.classList.remove('active-view'));
    document.querySelectorAll('.cyber-nav-link, .nav-admin-btn').forEach(l => l.classList.remove('active'));

    const targetView = document.getElementById(`view-${viewName}`);
    const targetNav = document.getElementById(`nav-${viewName}`);
    if (targetView) targetView.classList.add('active-view');
    if (targetNav) targetNav.classList.add('active');
    window.scrollTo({ top: 0, behavior: 'smooth' });

    // close the mobile menu after navigating
    const menu = document.getElementById('navbarContent');
    if (menu && menu.classList.contains('show') && window.bootstrap) {
        window.bootstrap.Collapse.getOrCreateInstance(menu).hide();
    }

    if (viewName === 'dashboard') renderDashboard();
    else if (viewName === 'history') renderHistoryTable();
    else if (viewName === 'admin') renderAdmin();
    else if (viewName === 'benchmarks') renderAnalytics();
    else if (viewName === 'landing') renderLandingPreview();
}

function newAnalysis() {
    switchView(currentResult && currentResult.type === 'email' ? 'email' : 'url');
}

/* ---------- dashboard ---------- */
function rowHtml(s, withId) {
    return `
        ${withId ? `<td class="font-monospace text-muted">#${s.id}</td>` : ''}
        <td><span class="badge bg-dark border border-secondary text-uppercase">${esc(s.type)}</span></td>
        <td><span class="font-monospace text-light">${esc(truncate(oneLine(s.input)))}</span></td>
        <td>${predBadge(s.pred)}</td>
        <td><strong class="${scoreClass(s.score)}">${s.score}%</strong></td>
        <td><span class="badge ${levelBadgeClass(s.level)}">${esc(s.level)}</span></td>
        <td class="text-muted small">${esc(fmtTime(s.ts))}</td>`;
}
function emptyRow(cols, msg) {
    return `<tr><td colspan="${cols}" class="text-center text-muted py-4">${esc(msg)}</td></tr>`;
}

function renderDashboard() {
    const low = scansHistory.filter(s => s.level === 'Low Risk').length;
    const med = scansHistory.filter(s => s.level === 'Medium Risk').length;
    const high = scansHistory.filter(s => s.level === 'High Risk').length;
    const urls = scansHistory.filter(s => s.type === 'url');
    const emails = scansHistory.filter(s => s.type === 'email');

    const count = (arr, pred) => arr.filter(s => s.pred === pred).length;
    const split = arr => `${count(arr, 'Phishing')} phishing • ${count(arr, 'Suspicious')} suspicious • ${count(arr, 'Legitimate')} safe`;
    const allPhish = scansHistory.filter(s => s.pred === 'Phishing');

    setText('dash-url-count', urls.length);
    setText('dash-url-sub', urls.length ? split(urls) : 'No URLs scanned yet');
    setText('dash-emails-analyzed', emails.length);
    setText('dash-emails-sub', emails.length ? split(emails) : 'No emails scanned yet');
    setText('dash-phish-urls', allPhish.length);
    setText('dash-phish-sub', `${allPhish.filter(s => s.type === 'url').length} URL • ${allPhish.filter(s => s.type === 'email').length} email`);
    setText('dash-total-scans', scansHistory.length);
    setText('dash-total-sub', `${count(scansHistory, 'Legitimate')} legitimate • ${count(scansHistory, 'Suspicious')} suspicious`);
    setText('legend-low', low);
    setText('legend-med', med);
    setText('legend-high', high);

    const ctx = document.getElementById('dashRiskChart');
    if (ctx && window.Chart) {
        if (riskChartInstance) riskChartInstance.destroy();
        const empty = scansHistory.length === 0;
        riskChartInstance = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: empty ? ['No scans yet'] : ['Low Risk', 'Medium Risk', 'High Risk'],
                datasets: [{
                    data: empty ? [1] : [low, med, high],
                    backgroundColor: empty ? ['rgba(100,116,139,0.35)'] : ['rgba(16,185,129,0.85)', 'rgba(245,158,11,0.85)', 'rgba(239,68,68,0.85)'],
                    borderColor: empty ? ['#475569'] : ['#10b981', '#f59e0b', '#ef4444'],
                    borderWidth: 2
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { enabled: !empty } }, cutout: '70%' }
        });
    }

    const tbody = document.getElementById('dashRecentScansBody');
    if (tbody) {
        tbody.innerHTML = '';
        if (!scansHistory.length) {
            tbody.innerHTML = emptyRow(7, 'No scans yet. Analyze a URL or email to see results here.');
        } else {
            scansHistory.slice(0, 5).forEach(s => {
                const row = document.createElement('tr');
                row.innerHTML = rowHtml(s, false) +
                    `<td class="text-end"><button onclick="viewHistoricalResult(${s.id})" class="btn btn-sm btn-outline-info">View</button></td>`;
                tbody.appendChild(row);
            });
        }
    }
}

let historyFilter = 'all';
function setHistoryFilter(f) { historyFilter = f; renderHistoryTable(); }

function renderHistoryTable() {
    const tbody = document.getElementById('historyTableBody');
    if (!tbody) return;
    tbody.innerHTML = '';
    document.querySelectorAll('#historyFilter button').forEach(b => {
        b.classList.toggle('active', b.dataset.filter === historyFilter);
        const n = b.dataset.filter === 'all' ? scansHistory.length : scansHistory.filter(s => s.type === b.dataset.filter).length;
        b.querySelector('.cnt').textContent = n;
    });
    const rows = historyFilter === 'all' ? scansHistory : scansHistory.filter(s => s.type === historyFilter);
    if (!rows.length) { tbody.innerHTML = emptyRow(8, scansHistory.length ? `No ${historyFilter} scans yet.` : 'No scan history yet.'); return; }
    rows.forEach(s => {
        const row = document.createElement('tr');
        row.innerHTML = rowHtml(s, true) +
            `<td class="text-end"><button onclick="viewHistoricalResult(${s.id})" class="btn btn-sm btn-outline-info">View</button></td>`;
        tbody.appendChild(row);
    });
}

function clearAllHistory() {
    if (!scansHistory.length) return;
    if (confirm('Clear all local scan history?')) {
        scansHistory = [];
        localStorage.removeItem(STORAGE_KEY);
        renderHistoryTable();
        renderDashboard();
    }
}

/* ---------- scanning ---------- */
function fillUrl(url) { document.getElementById('standaloneUrlInput').value = url; }

function runQuickUrlScan() {
    const val = document.getElementById('dashQuickUrlInput').value.trim();
    if (!val) { showAlert('Enter a URL to analyze.', 'warning'); return; }
    document.getElementById('standaloneUrlInput').value = val;
    switchView('url');
    handleUrlSubmit(new Event('submit'));
}

async function runScan(kind, input, radarId, btnId) {
    const radar = document.getElementById(radarId);
    const btn = document.getElementById(btnId);
    if (!input) { showAlert(kind === 'url' ? 'Enter a URL to analyze.' : 'Paste email content to analyze.', 'warning'); return; }
    if (kind === 'email' && input.length < 10) { showAlert('Please paste a longer email (at least 10 characters).', 'warning'); return; }
    radar.style.display = 'block';
    btn.disabled = true;
    try {
        const endpoint = kind === 'url' ? '/api/scan/url' : '/api/scan/email';
        const payload = kind === 'url' ? {url: input} : {text: input};
        const response = await fetch(endpoint, {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || 'Scan request failed.');
        const score = Number(data.risk_score);
        const prediction = score >= 65 ? 'Phishing' : score >= 35 ? 'Suspicious' : 'Legitimate';
        const flags = data.flags || [];
        const indicators = flags.map(f => ({
            type: f.rule || f.type || 'Detection signal',
            severity: String(f.severity || 'MEDIUM').toUpperCase(),
            description: f.description || f.explanation || f.rule || 'Detection signal triggered.',
            weight: f.severity === 'high' ? 25 : f.severity === 'medium' ? 15 : 8
        }));
        if (!indicators.length) indicators.push({type:'No strong indicators found', severity:'INFO',
            description:'The analysis did not identify strong phishing indicators. This is not a guarantee of safety.', weight:0});
        const recommendation = prediction === 'Phishing'
            ? 'Do not open this link or follow its instructions. Never enter credentials or payment details. Report the message to the relevant security team.'
            : prediction === 'Suspicious'
            ? 'Treat this target cautiously. Do not enter credentials or payment details; verify the organisation using its official app or a manually typed address.'
            : 'No significant phishing indicators were detected. This automated assessment cannot guarantee that a URL or message is safe.';
        const result = {
            id: data.scan_id, type: kind, input, prediction,
            risk_percentage: score.toFixed(1),
            risk_level: score >= 65 ? 'High Risk' : score >= 35 ? 'Medium Risk' : 'Low Risk',
            signals: indicators.filter(i => i.weight > 0).length,
            indicators, model_used: data.engine || (kind === 'url' ? 'Random Forest + Gradient Boosting URL model' : 'Email heuristic engine'),
            recommendation
        };
        saveAndDisplayResult(result);
    } catch (err) {
        showAlert(err.message || 'Unable to connect to the PhishGuard server.', 'danger');
    } finally {
        radar.style.display = 'none';
        btn.disabled = false;
    }
}

function handleUrlSubmit(e) {
    e.preventDefault();
    runScan('url', document.getElementById('standaloneUrlInput').value.trim(), 'urlRadarScan', 'urlSubmitBtn');
}
function handleEmailSubmit(e) {
    e.preventDefault();
    runScan('email', document.getElementById('standaloneEmailInput').value.trim(), 'emailRadarScan', 'emailSubmitBtn');
}

function saveAndDisplayResult(result) {
    currentResult = result;

    // Clear the successful scan's input so the next analysis starts with a blank form.
    // Keep the scanned content in `result` and history for the report/audit trail.
    if (result.type === 'url') {
        const urlInput = document.getElementById('standaloneUrlInput');
        if (urlInput) urlInput.value = '';
    } else if (result.type === 'email') {
        const emailInput = document.getElementById('standaloneEmailInput');
        if (emailInput) emailInput.value = '';
        updateCharCount();
    }
    const nextId = result.id || (scansHistory.reduce((m, s) => Math.max(m, Number(s.id) || 0), 0) + 1);
    const scan = {
        id: nextId,
        type: result.type,
        input: result.input.slice(0, 3000),
        pred: result.prediction,
        score: parseFloat(result.risk_percentage),
        level: result.risk_level,
        ts: Date.now(),
        full: { ...result, input: result.input.slice(0, 3000) }
    };
    scansHistory.unshift(scan);
    if (scansHistory.length > MAX_HISTORY) scansHistory.length = MAX_HISTORY;
    persistHistory();
    displayDetailedResult(scan.full, scan.id, scan.ts);
    switchView('results');
}

function viewHistoricalResult(scanId) {
    const item = scansHistory.find(s => s.id === scanId);
    if (!item) return;
    currentResult = item.full;
    displayDetailedResult(item.full, item.id, item.ts);
    switchView('results');
}

/* ---------- detailed report ---------- */
const VERDICTS = {
    'Phishing': { color: '#ef4444', icon: 'bi-shield-x', iconCls: 'stat-icon danger', titleCls: 'text-danger', title: 'PHISHING THREAT DETECTED' },
    'Suspicious': { color: '#f59e0b', icon: 'bi-shield-exclamation', iconCls: 'stat-icon warning', titleCls: 'text-warning', title: 'SUSPICIOUS: REVIEW CAREFULLY' },
    'Legitimate': { color: '#10b981', icon: 'bi-shield-check', iconCls: 'stat-icon success', titleCls: 'text-success', title: 'NO PHISHING INDICATORS FOUND' }
};

function displayDetailedResult(res, id, ts) {
    const score = parseFloat(res.risk_percentage);
    const v = VERDICTS[res.prediction] || VERDICTS.Legitimate;

    setText('res-badge-id', `Scan #${id} • ${res.type.toUpperCase()}`);
    setText('res-timestamp', fmtTime(ts));
    setText('res-target-text', res.input);
    setText('res-model-used', `Analysis generated by the ${res.model_used}`);

    document.getElementById('res-verdict-card').style.borderColor = v.color;
    const icon = document.getElementById('res-verdict-icon');
    icon.className = v.iconCls;
    icon.innerHTML = `<i class="bi ${v.icon}"></i>`;
    const title = document.getElementById('res-verdict-title');
    title.className = `fw-bold mb-0 ${v.titleCls}`;
    title.textContent = v.title;

    const pct = document.getElementById('res-prob-pct');
    pct.textContent = `${res.risk_percentage}%`;
    pct.className = `fs-4 fw-bold ${scoreClass(score)}`;

    const meter = document.getElementById('res-meter-fill');
    meter.style.width = `${score}%`;
    meter.className = `risk-meter-fill ${score >= 60 ? 'high' : score >= 35 ? 'medium' : 'low'}`;

    const lvl = document.getElementById('res-risk-level');
    lvl.textContent = res.risk_level;
    lvl.className = `badge ${levelBadgeClass(res.risk_level)} mt-1`;

    setText('res-confidence', String(res.signals));
    setText('res-recommendation', res.recommendation);
    document.getElementById('res-rec-box').style.borderLeftColor = v.color;

    const list = document.getElementById('res-indicators-list');
    list.innerHTML = '';
    res.indicators.forEach(ind => {
        const item = document.createElement('div');
        item.className = 'p-3 rounded glass-card border-secondary';
        item.style.background = 'rgba(13, 21, 39, 0.6)';
        item.innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-1">
                <strong class="text-white small">${esc(ind.type)}${ind.weight ? ` <span class="text-muted fw-normal">(+${ind.weight})</span>` : ''}</strong>
                <span class="badge ${sevBadgeClass(ind.severity)}" style="font-size:0.65rem;">${esc(ind.severity)}</span>
            </div>
            <p class="text-secondary small mb-0">${esc(ind.description)}</p>`;
        list.appendChild(item);
    });
}

/* ---------- email helpers ---------- */
const emailSamples = {
    work: "Hi Alex,\n\nPlease find attached the weekly sprint summary and bug burn-down chart for Project 1. Let us catch up briefly tomorrow at 10:30 AM to discuss the API migration.\n\nBest regards,\nSarah Jenkins",
    shipping: "Dear Customer,\n\nYour package reservation #ORD-83921 has departed our fulfillment center and is on track for Thursday delivery. Track the package status anytime via your dashboard.",
    paypal: "URGENT: Your PayPal account has been limited due to suspicious unauthorized access from Russia.\n\nPlease submit your debit card number, expiration date, and PIN immediately to restore access within 24 hours:\nhttp://paypal-resolution-center.top/auth/verify\n\nFailure to comply will result in permanent account termination.",
    ceo: "From: Executive Office\nSubject: Urgent Wire Assistance\n\nI am currently in an executive board meeting and cannot take calls. I need you to immediately process a confidential wire transfer of $45,000 to our vendor for contract settlement. Send confirmation slip once wired.",
    irs: "IRS Notification: We have completed your annual tax calculation. You have an unclaimed federal refund of $1,450.00.\n\nFill out the direct deposit verification form here to deposit funds into your checking account: http://irs-refund-portal.xyz/claim"
};

function fillEmail(key) {
    if (emailSamples[key]) {
        document.getElementById('standaloneEmailInput').value = emailSamples[key];
        updateCharCount();
    }
}
function updateCharCount() {
    setText('standaloneCharCount', `${document.getElementById('standaloneEmailInput').value.length} characters`);
}

function copyReportText() {
    if (!currentResult) return;
    const r = currentResult;
    const text = `PHISHGUARD THREAT REPORT\nVerdict: ${r.prediction.toUpperCase()}\nRisk Score: ${r.risk_percentage}%\nRisk Level: ${r.risk_level}\nTarget: ${r.input}\nSignals: ${r.indicators.filter(i => i.weight > 0).map(i => i.type).join('; ') || 'none'}\nRecommendation: ${r.recommendation}`;
    const btn = document.getElementById('copyResultBtn');
    const done = ok => {
        btn.innerHTML = ok ? '<i class="bi bi-check2 me-1"></i> Copied!' : '<i class="bi bi-x me-1"></i> Copy failed';
        btn.className = ok ? 'btn btn-success btn-sm' : 'btn btn-danger btn-sm';
        setTimeout(() => {
            btn.innerHTML = '<i class="bi bi-clipboard me-1"></i> Copy Report Summary';
            btn.className = 'btn btn-cyber-secondary btn-sm';
        }, 2000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => done(true)).catch(() => done(false));
    } else { done(false); }
}

/* ---------- admin / telemetry (this browser only) ---------- */
function renderAdmin() {
    const n = scansHistory.length;
    const today = new Date().toDateString();
    setText('adm-total', n);
    setText('adm-phish', scansHistory.filter(s => s.pred === 'Phishing').length);
    setText('adm-susp', scansHistory.filter(s => s.pred === 'Suspicious').length);
    setText('adm-legit', scansHistory.filter(s => s.pred === 'Legitimate').length);
    setText('adm-today', scansHistory.filter(s => new Date(s.ts).toDateString() === today).length);

    const labels = [], phish = [], susp = [], legit = [];
    for (let i = 6; i >= 0; i--) {
        const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - i);
        const key = d.toDateString();
        labels.push(d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric' }));
        const day = scansHistory.filter(s => new Date(s.ts).toDateString() === key);
        phish.push(day.filter(s => s.pred === 'Phishing').length);
        susp.push(day.filter(s => s.pred === 'Suspicious').length);
        legit.push(day.filter(s => s.pred === 'Legitimate').length);
    }

    const ctx = document.getElementById('adminGlobalChart');
    if (!ctx || !window.Chart) return;
    if (adminChartInstance) adminChartInstance.destroy();
    adminChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels,
            datasets: [
                { label: 'Phishing', data: phish, backgroundColor: 'rgba(239,68,68,0.75)', borderColor: '#ef4444', borderWidth: 1 },
                { label: 'Suspicious', data: susp, backgroundColor: 'rgba(245,158,11,0.75)', borderColor: '#f59e0b', borderWidth: 1 },
                { label: 'Legitimate', data: legit, backgroundColor: 'rgba(16,185,129,0.75)', borderColor: '#10b981', borderWidth: 1 }
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            scales: {
                y: { beginAtZero: true, ticks: { color: '#94a3b8', precision: 0 }, grid: { color: 'rgba(255,255,255,0.08)' } },
                x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
            },
            plugins: { legend: { labels: { color: '#f8fafc' } } }
        }
    });
}

/* ---------- analytics: live stats + built-in self-test ---------- */
function renderAnalytics() {
    const urls = scansHistory.filter(s => s.type === 'url');
    const emails = scansHistory.filter(s => s.type === 'email');
    const flagged = scansHistory.filter(s => s.pred !== 'Legitimate').length;

    setText('an-total', scansHistory.length);
    setText('an-rate', scansHistory.length ? `${((flagged / scansHistory.length) * 100).toFixed(1)}%` : '0%');
    setText('an-url-avg', urls.length ? `${avg(urls.map(s => s.score)).toFixed(1)}` : '0');
    setText('an-email-avg', emails.length ? `${avg(emails.map(s => s.score)).toFixed(1)}` : '0');

    // most frequently triggered indicators
    const counts = {};
    scansHistory.forEach(s => (s.full.indicators || []).forEach(i => {
        if (i.weight > 0) counts[i.type] = (counts[i.type] || 0) + 1;
    }));
    const top = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const box = document.getElementById('an-top-indicators');
    if (!top.length) {
        box.innerHTML = '<p class="text-muted small mb-0">No indicators triggered yet. Scan something suspicious to see statistics here.</p>';
    } else {
        const max = top[0][1];
        box.innerHTML = top.map(([name, c]) => `
            <div class="mb-3">
                <div class="d-flex justify-content-between small mb-1"><span class="text-light">${esc(name)}</span><span class="text-muted">${c} scan${c > 1 ? 's' : ''}</span></div>
                <div class="risk-meter"><div class="risk-meter-fill medium" style="width:${(c / max) * 100}%"></div></div>
            </div>`).join('');
    }

    const t = runSelfTest();
    document.getElementById('st-url').innerHTML = selfTestCard('URL Engine', t.url, 'border-cyan');
    document.getElementById('st-email').innerHTML = selfTestCard('Email Engine', t.email, 'border-purple');
}

function pct(x) { return (x * 100).toFixed(1) + '%'; }

function selfTestCard(title, r, borderCls) {
    const metric = (label, val, cls) => `
        <div class="col-md-3 col-6"><div class="glass-card p-3 text-center">
            <span class="text-muted small text-uppercase">${label}</span>
            <h3 class="fw-bold ${cls} mt-1 mb-0">${val}</h3></div></div>`;
    const cell = (label, val, cls) => `
        <div class="col-6"><div class="p-2 rounded border ${cls}">
            <small class="text-muted d-block" style="font-size:0.65rem;">${label}</small>
            <strong class="fs-5">${val}</strong></div></div>`;
    const misses = r.rows.filter(x => !x.ok);
    const missHtml = misses.length ? misses.map(x => `
        <tr><td class="font-monospace small">${esc(truncate(oneLine(x.input), 70))}</td>
        <td>${esc(x.expected)}</td><td>${predBadge(x.predicted)}</td><td>${x.score}%</td></tr>`).join('')
        : `<tr><td colspan="4" class="text-center text-muted">No misclassifications in this sample set.</td></tr>`;

    return `
    <div class="glass-card p-4 p-md-5 mb-4 ${borderCls}">
        <h4 class="fw-bold text-white mb-1">${title} Self-Test</h4>
        <p class="text-secondary small mb-4">${r.n} hand-labelled samples run through the engine in your browser just now. A sample counts as flagged when its risk score is 35 or higher.</p>
        <div class="row g-3 mb-4">
            ${metric('Accuracy', pct(r.acc), 'text-cyan')}
            ${metric('Precision', pct(r.prec), 'text-purple')}
            ${metric('Recall', pct(r.rec), 'text-success')}
            ${metric('F1-Score', r.f1.toFixed(3), 'text-warning')}
        </div>
        <div class="row g-4">
            <div class="col-md-7">
                <h6 class="text-white mb-2">Misclassified samples</h6>
                <div class="table-responsive"><table class="table-cyber">
                    <thead><tr><th>Sample</th><th>Expected</th><th>Got</th><th>Score</th></tr></thead>
                    <tbody>${missHtml}</tbody></table></div>
            </div>
            <div class="col-md-5">
                <div class="p-3 bg-dark rounded border border-secondary text-center">
                    <span class="text-white small fw-semibold d-block mb-2">Confusion Matrix (${r.n} samples)</span>
                    <div class="row g-2">
                        ${cell('TRUE NEGATIVE', r.tn, 'border-success text-success')}
                        ${cell('FALSE POSITIVE', r.fp, 'border-danger text-danger')}
                        ${cell('FALSE NEGATIVE', r.fn, 'border-warning text-warning')}
                        ${cell('TRUE POSITIVE', r.tp, 'border-success text-success')}
                    </div>
                </div>
            </div>
        </div>
    </div>`;
}

/* ---------- landing preview (computed live, nothing hard-coded) ---------- */
function renderLandingPreview() {
    const sample = 'http://192.168.1.10/paypal-verify/login.php?client=8921&auth=token';
    const r = analyzeUrl(sample);
    if (r.error) return;
    const v = VERDICTS[r.prediction];
    setText('lp-url', sample);
    setText('lp-risk', `Risk: ${r.risk_percentage}% (${r.risk_level.replace(' Risk', '')})`);
    const tag = document.getElementById('lp-tag');
    tag.className = `badge ${r.prediction === 'Phishing' ? 'bg-danger' : r.prediction === 'Suspicious' ? 'bg-warning text-dark' : 'bg-success'} text-white`;
    tag.innerHTML = `<i class="bi bi-radioactive me-1"></i> ${esc(v.title)}`;
    document.getElementById('lp-indicators').innerHTML = r.indicators.filter(i => i.weight > 0).slice(0, 3).map(i => `
        <div class="col-md-4"><i class="bi bi-exclamation-octagon text-danger me-1"></i> ${esc(i.type)}</div>`).join('');
}

/* ---------- init ---------- */
document.addEventListener('DOMContentLoaded', () => {
    renderDashboard();
    renderLandingPreview();
    const quick = document.getElementById('dashQuickUrlInput');
    if (quick) quick.addEventListener('keydown', e => { if (e.key === 'Enter') runQuickUrlScan(); });
});

    