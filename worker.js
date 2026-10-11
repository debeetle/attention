import { setVapidDetails, sendNotification } from './webpush.js';
import { buildQWeatherAuthorizationHeader } from './qweather-jwt.js';

// ---------------------------------------------------------------------------
// Constants & Configuration
// ---------------------------------------------------------------------------
const SHANGHAI_TZ = 'Asia/Shanghai';
const HISTORY_KEY = 'items';
const HISTORY_LIMIT = 300;
const HISTORY_RETENTION_MS = 3 * 24 * 60 * 60 * 1000;
const QWEATHER_API_HOST = 'mh7mdaq86q.re.qweatherapi.com';

const UNWRAP_TAGS = new Set(['b', 'strong', 'em']);
const DROP_TAGS = new Set(['script', 'link', 'img']);
const DROP_ATTRIBUTES = new Set(['style', 'class', 'title']);

const ENTITIES = {
    nbsp: ' ', hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’',
    ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', apos: "'", amp: '&', lt: '<', gt: '>', quot: '"'
};

// ---------------------------------------------------------------------------
// Crypto & KV Helpers
// ---------------------------------------------------------------------------
const base64ToUint8Array = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

async function aesGcmEncrypt(rawKeyB64, plaintext) {
    const key = await crypto.subtle.importKey('raw', base64ToUint8Array(rawKeyB64), 'AES-GCM', false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
    return { iv: Array.from(iv), ct: Array.from(new Uint8Array(ct)) };
}

async function aesGcmDecrypt(rawKeyB64, ivArr, ctArr) {
    const key = await crypto.subtle.importKey('raw', base64ToUint8Array(rawKeyB64), 'AES-GCM', false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(ivArr) }, key, new Uint8Array(ctArr).buffer);
    return new TextDecoder().decode(pt);
}

async function sha256hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// VAPID & General Helpers
// ---------------------------------------------------------------------------
const toAbsoluteUrl = (url, base) => {
    try { return new URL(url, base || undefined).toString(); } catch { return url || ''; }
};

let vapidInitialized = false;
function initializeVapid(env) {
    if (vapidInitialized) return;
    if (env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY) {
        setVapidDetails(env.VAPID_SUBJECT || 'mailto:nobody@example.com', env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY);
        vapidInitialized = true;
    } else {
        console.error('[VAPID] missing VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY');
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency Stack-Based XML AST Parser
// ---------------------------------------------------------------------------
const STOP_NODES = new Set(['summary', 'description', 'content']);

function parseXmlToAst(xml) {
    const root = {};
    const stack = [root];
    let i = 0;
    const len = xml.length;

    while (i < len) {
        const openIdx = xml.indexOf('<', i);
        if (openIdx === -1) break;

        // Text between tags
        if (openIdx > i) {
            const text = xml.slice(i, openIdx).trim();
            if (text && stack.length > 1) {
                const top = stack[stack.length - 1];
                top['#text'] = (top['#text'] ? top['#text'] + ' ' : '') + text;
            }
        }

        // CDATA block
        if (xml.startsWith('<![CDATA[', openIdx)) {
            const cdataEnd = xml.indexOf(']]>', openIdx + 9);
            if (cdataEnd === -1) break;
            const cdata = xml.slice(openIdx + 9, cdataEnd);
            const top = stack[stack.length - 1];
            if (top) {
                top['__cdata'] = (top['__cdata'] || '') + cdata;
                top['#text'] = (top['#text'] || '') + cdata;
            }
            i = cdataEnd + 3;
            continue;
        }

        // Comment <!-- ... -->
        if (xml.startsWith('<!--', openIdx)) {
            const commentEnd = xml.indexOf('-->', openIdx + 4);
            i = commentEnd === -1 ? len : commentEnd + 3;
            continue;
        }

        // XML declaration / DOCTYPE <?xml ... ?> or <!DOCTYPE ...>
        if (xml[openIdx + 1] === '?' || xml[openIdx + 1] === '!') {
            const piEnd = xml.indexOf('>', openIdx);
            i = piEnd === -1 ? len : piEnd + 1;
            continue;
        }

        // Close tag </tag>
        if (xml[openIdx + 1] === '/') {
            const closeEnd = xml.indexOf('>', openIdx + 2);
            if (closeEnd === -1) break;
            if (stack.length > 1) stack.pop();
            i = closeEnd + 1;
            continue;
        }

        // Open tag <tag attr="val"> or <tag />
        const closeAngle = xml.indexOf('>', openIdx + 1);
        if (closeAngle === -1) break;

        const isSelfClosing = xml[closeAngle - 1] === '/';
        const tagContent = xml.slice(openIdx + 1, isSelfClosing ? closeAngle - 1 : closeAngle).trim();

        const firstSpace = tagContent.search(/\s/);
        const tagName = firstSpace === -1 ? tagContent : tagContent.slice(0, firstSpace);

        const node = {};
        if (firstSpace !== -1) {
            const attrStr = tagContent.slice(firstSpace).trim();
            const attrRegex = /([a-zA-Z0-9_:-]+)\s*=\s*(["'])([\s\S]*?)\2/g;
            let m;
            while ((m = attrRegex.exec(attrStr)) !== null) {
                node[m[1]] = m[3];
            }
        }

        const parent = stack[stack.length - 1];
        if (parent[tagName]) {
            if (!Array.isArray(parent[tagName])) {
                parent[tagName] = [parent[tagName]];
            }
            parent[tagName].push(node);
        } else {
            parent[tagName] = node;
        }

        // Stop nodes: for summary/description/content, capture raw inner content directly
        const bareTag = (tagName.includes(':') ? tagName.split(':').pop() : tagName).toLowerCase();
        if (!isSelfClosing && STOP_NODES.has(bareTag)) {
            const endTag = '</' + tagName + '>';
            let endIdx = xml.indexOf(endTag, closeAngle + 1);
            if (endIdx === -1) {
                const lowerXml = xml.slice(closeAngle + 1).toLowerCase();
                const lowerEnd = lowerXml.indexOf('</' + tagName.toLowerCase() + '>');
                if (lowerEnd !== -1) endIdx = closeAngle + 1 + lowerEnd;
            }
            if (endIdx !== -1) {
                let raw = xml.slice(closeAngle + 1, endIdx).trim();
                if (raw.startsWith('<![CDATA[') && raw.endsWith(']]>')) {
                    const cdata = raw.slice(9, -3);
                    node['__cdata'] = cdata;
                    node['#text'] = cdata;
                } else {
                    node['__cdata'] = raw;
                    node['#text'] = raw;
                }
                i = endIdx + endTag.length;
                continue;
            }
        }

        if (!isSelfClosing) {
            stack.push(node);
        }
        i = closeAngle + 1;
    }

    return root;
}

// ---------------------------------------------------------------------------
// Text & XML Parsing Helpers
// ---------------------------------------------------------------------------
const asArray = v => v == null ? [] : Array.isArray(v) ? v : [v];
const xmlText = v => v == null ? '' : typeof v === 'string' ? v : Array.isArray(v) ? v.map(xmlText).filter(Boolean).join(' ') : String(v['#text'] || v.__cdata || '');
const xmlHtml = v => v == null ? '' : typeof v === 'string' ? v : Array.isArray(v) ? v.map(xmlHtml).filter(Boolean).join('') : String(v.__cdata || v['#text'] || '');

const decodeXmlEntities = str => (str || '').replace(/&amp;#160;/g, '&#160;').replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, c) => {
    if (c[0] === '#') {
        const hex = c[1] === 'x' || c[1] === 'X';
        return String.fromCodePoint(parseInt(hex ? c.slice(2) : c.slice(1), hex ? 16 : 10));
    }
    return ENTITIES[c.toLowerCase()] || m;
});

function cleanText(str) {
    return decodeXmlEntities(str || '')
        .replace(/[\u0000-\u001f\u007f]+/g, ' ')
        .replace(/\s*['"`]*\s*UNIQ--[\w-]+-QINU\s*['"`]*\s*/g, ' ')
        .replace(/\s+/g, ' ').trim();
}

function truncateSentences(text, sentenceCount) {
    if (!sentenceCount || !text) return text;
    const segmenter = new Intl.Segmenter(undefined, { granularity: 'sentence' });
    let count = 0;
    let truncated = '';
    for (const { segment } of segmenter.segment(text)) {
        truncated += segment;
        if (segment.trim() && ++count >= sentenceCount) break;
    }
    return truncated.trim() || text;
}

function sanitizeHref(href, baseUrl) {
    try {
        const u = new URL(href, baseUrl || undefined);
        if (u.protocol === 'http:' || u.protocol === 'https:') return u.toString();
    } catch { }
    return '';
}

function resolveFeedLink(linkNode, baseUrl = '') {
    for (const link of asArray(linkNode)) {
        const href = typeof link === 'object' && link.href ? xmlText(link.href) : xmlText(link);
        const rel = typeof link === 'object' && link.rel ? xmlText(link.rel).trim().toLowerCase() : '';
        if (href.trim() && (!rel || rel === 'alternate')) return toAbsoluteUrl(href.trim(), baseUrl);
    }
    return '';
}

function parseFeedItemBase(itemNode, feedBaseUrl) {
    const link = resolveFeedLink(itemNode.link, feedBaseUrl);
    return {
        title: xmlText(itemNode.title).replace(/<[^>]+>/g, '').trim(),
        link,
        itemId: xmlText(itemNode.id || itemNode.guid).trim() || link,
        publishedAt: xmlText(itemNode.updated || itemNode.published || itemNode.pubDate).trim(),
        rawContent: xmlHtml(itemNode.summary || itemNode.content || itemNode.description)
    };
}

// ---------------------------------------------------------------------------
// Feed Item Extractors
// ---------------------------------------------------------------------------
async function extractStandardFeedItem(base, sourceKey, options = {}) {
    const { sentences = 5, notiPrefix = '', emptyContent = false, maxLi = Infinity } = options;
    let imageUrl = '';
    const textParts = [];
    let dropDepth = 0;
    let liCount = 0;

    const cleanedContent = cleanText(base.rawContent);
    const transformed = await new HTMLRewriter()
        .on('*', {
            element(el) {
                const tag = el.tagName.toLowerCase();
                const baseUrl = base.link;

                if ((tag === 'img' || tag === 'media:content' || tag === 'media:thumbnail') && !imageUrl) {
                    const src = el.getAttribute('src') || el.getAttribute('url');
                    if (src) imageUrl = toAbsoluteUrl(src, baseUrl);
                }

                if (tag === 'li' && maxLi < Infinity) {
                    if (liCount >= maxLi) {
                        el.remove();
                        dropDepth++;
                        el.onEndTag(() => dropDepth--);
                        return;
                    }
                    el.onEndTag(() => { liCount++; });
                }

                if (DROP_TAGS.has(tag) || (tag === 'span' && el.getAttribute('typeof') === 'mw:File')) {
                    el.remove();
                    if (tag !== 'img' && tag !== 'link') {
                        dropDepth++;
                        el.onEndTag(() => dropDepth--);
                    }
                    return;
                }

                if (UNWRAP_TAGS.has(tag)) return el.removeAndKeepContent();

                for (const name of Array.from(el.attributes, ([attrName]) => attrName)) {
                    if (name.startsWith('on') || DROP_ATTRIBUTES.has(name)) el.removeAttribute(name);
                }

                if (tag === 'a') {
                    const href = sanitizeHref(el.getAttribute('href'), baseUrl);
                    if (href) el.setAttribute('href', href);
                }
            },
            text(txt) {
                if (dropDepth > 0) return;
                textParts.push(txt.text);
            }
        })
        .transform(new Response(cleanedContent, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
        .text().catch(() => '');

    const title = cleanText(base.title);
    const rawText = cleanText(textParts.join(''));
    const body = (sentences > 0 ? truncateSentences(rawText, sentences) : rawText) || title;

    return {
        sourceKey,
        title,
        link: base.link,
        content: emptyContent ? '' : (transformed || '').trim(),
        notiTitle: notiPrefix ? `${notiPrefix} ${title}`.trim() : title,
        notiBody: body,
        imageUrl,
        itemId: base.itemId,
        publishedAt: base.publishedAt
    };
}

const SOURCE_EXTRACTORS = {
    'ithome': (base, sourceKey) => {
        const title = cleanText(base.title);
        return {
            sourceKey,
            title,
            link: base.link,
            content: '',
            notiTitle: '[IThome]',
            notiBody: title,
            imageUrl: '',
            itemId: base.itemId,
            publishedAt: base.publishedAt
        };
    },

    'picture of the day': async (base, sourceKey) => {
        const item = await extractStandardFeedItem(base, sourceKey, { sentences: 1, emptyContent: true });
        item.notiTitle = '[Potd]';
        return item;
    },

    'on this day': async (base, sourceKey) => {
        let pTitle = '';
        let firstPDone = false;
        let insideP = false;
        let currentLiHtml = '';
        let insideLi = false;
        let selectedLiText = '';
        let imageUrl = '';
        const baseUrl = base.link;

        await new HTMLRewriter()
            .on('p', {
                element(el) {
                    if (!firstPDone) {
                        insideP = true;
                        el.onEndTag(() => {
                            insideP = false;
                            pTitle = pTitle.replace(/\s+/g, ' ').trim();
                            firstPDone = true;
                        });
                    }
                },
                text(txt) {
                    if (insideP && !firstPDone) pTitle += txt.text;
                }
            })
            .on('img', {
                element(el) {
                    const src = el.getAttribute('src') || el.getAttribute('url');
                    if (src && !imageUrl) imageUrl = toAbsoluteUrl(src, baseUrl);
                }
            })
            .on('li', {
                element(el) {
                    currentLiHtml = '';
                    insideLi = true;
                    el.onEndTag(() => {
                        insideLi = false;
                        const text = currentLiHtml.replace(/\s+/g, ' ').trim();
                        if (/pictured|depicted/i.test(text) || !selectedLiText) {
                            selectedLiText = text;
                        }
                    });
                },
                text(txt) {
                    if (insideLi) currentLiHtml += txt.text;
                }
            })
            .on('a', {
                element(el) {
                    const href = sanitizeHref(el.getAttribute('href'), baseUrl);
                    if (href) el.setAttribute('href', href);
                    if (insideLi && href) {
                        currentLiHtml += `<a href="${href}">`;
                        el.onEndTag(() => { currentLiHtml += '</a>'; });
                    }
                }
            })
            .transform(new Response(cleanText(base.rawContent), { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
            .text().catch(() => '');

        const baseTitle = cleanText(base.title);
        const title = cleanText(pTitle) || baseTitle;
        const text = cleanText(selectedLiText.replace(/<[^>]+>/g, ''));

        return {
            sourceKey,
            title,
            link: base.link,
            content: selectedLiText,
            notiTitle: `[Otd] ${title}`,
            notiBody: text || title,
            imageUrl,
            itemId: base.itemId,
            publishedAt: base.publishedAt
        };
    },

    'do you know': (base, sourceKey) =>
        extractStandardFeedItem(base, sourceKey, { sentences: 0, notiPrefix: '[Dyk]', maxLi: 3 }),

    'sspai': (base, sourceKey) =>
        extractStandardFeedItem(base, sourceKey, { notiPrefix: '[Pai]' })
};

async function parseFeedItem(itemNode, feedBaseUrl, source) {
    const base = parseFeedItemBase(itemNode, feedBaseUrl);
    const sourceKey = (source?.sourceKey || '').toLowerCase();
    const extractor = SOURCE_EXTRACTORS[sourceKey] || extractStandardFeedItem;
    return extractor(base, sourceKey);
}

async function parseFeedItems(feedText, source = null) {
    const parsed = parseXmlToAst(feedText);
    const root = parsed.feed || parsed.rss?.channel;
    if (!root) return [];

    const baseUrl = resolveFeedLink(root.link || root.atomLink);
    const items = await Promise.all(asArray(root.entry || root.item || []).map(n => parseFeedItem(n, baseUrl, source)));
    return items.sort((a, b) => (Date.parse(a.publishedAt) || 0) - (Date.parse(b.publishedAt) || 0));
}

// ---------------------------------------------------------------------------
// Default Sources Configuration
// ---------------------------------------------------------------------------
const DEFAULT_RSS_SOURCES = [
    {
        sourceKey: 'picture of the day',
        feedUrl: 'https://en.wikipedia.org/w/api.php?action=featuredfeed&feed=potd&feedformat=atom',
        crons: ['0 1 * * *']
    },
    {
        sourceKey: 'on this day',
        feedUrl: 'https://en.wikipedia.org/w/api.php?action=featuredfeed&feed=onthisday&feedformat=atom',
        crons: ['0 1 * * *']
    },
    {
        sourceKey: 'do you know',
        feedUrl: 'https://zh.wikipedia.org/w/api.php?action=featuredfeed&feed=dyk&feedformat=atom',
        crons: ['0 1 * * *']
    },
    {
        sourceKey: 'sspai',
        feedUrl: 'https://sspai.com/feed',
        crons: ['0 0,4,8,12 * * *']
    },
    {
        sourceKey: 'ithome',
        feedUrl: 'https://www.ithome.com/rss/',
        ignore: [
            '车', '智驾', '纯电', '混动', '奇瑞', '小鹏', '蔚来', '理想', '比亚迪', '零跑', '吉利', '极氪', '领克', '长城', '法拉第未来', '问界', '智界', '尊界', '享界', '岚图', '追觅', '保时捷', '券', '补贴', '国补', '立减', '红包', '降价', '到手价', '促销', '月卡', '年卡', '电影', '快手', '抖音', '微博', '荣耀', '显示器', '风冷', '水冷'
        ],
        ai: [
            '!导购',
            '!造谣',
            '!电商',
            '!娱乐八卦',
            '!IT早报',
        ],
        push: ['苹果', '微软', '谷歌', '英伟达', 'AI', '人工智能'],
        crons: ['0 0,4,8,12 * * *']
    }
];

// ---------------------------------------------------------------------------
// Unified Subscriptions & Push Dispatch
// ---------------------------------------------------------------------------
function getAppBaseUrl(env) {
    const raw = env?.APP_BASE_URL || 'https://attention.debeetle.cn.eu.org';
    return raw.replace(/\/+$/, '');
}

// Each source (and the weather alert) declares its own cron; the single hourly
// trigger in wrangler.toml fans out to whichever entries match the current
// UTC hour. Keeping one trigger avoids overlapping expressions firing two
// concurrent scheduled() runs that race on the KV history read-modify-write.
const WEATHER_ALERT_CRON = '0 */3 * * *';
function cronHourMatch(expr, hour) {
    const field = String(expr || '').split(' ')[1];
    if (field === undefined) return false;
    if (field === '*') return true;
    return field.split(',').some((part) => {
        if (part.includes('/')) {
            const step = parseInt(part.split('/')[1], 10);
            return Number.isFinite(step) && step > 0 && hour % step === 0;
        }
        return parseInt(part, 10) === hour;
    });
}

const buildNotificationPayload = (item, env = null) => {
    // Cross-origin articles load straight into the home screen webview and
    // trap the user (standalone has no back affordance), so navigate to the
    // reader shell that frames the article beneath a persistent bar. In-scope
    // links open in place.
    const baseUrl = getAppBaseUrl(env);
    let navigate = `${baseUrl}/`;
    if (item.link) {
        navigate = item.link.startsWith(baseUrl)
            ? item.link
            : `${baseUrl}/read?u=${encodeURIComponent(item.link)}`;
    }
    return {
        web_push: 8030,
        notification: {
            title: item.notiTitle,
            body: item.notiBody || '',
            silent: false,
            app_badge: '1',
            navigate
        }
    };
};

async function listSubscriptions(env) {
    const { keys } = await env.SUBS.list();
    const out = [];
    for (const { name } of keys) {
        if (name === HISTORY_KEY || name.startsWith('pointer:')) continue;
        try {
            const raw = await env.SUBS.get(name);
            if (!raw) continue;
            const parsed = JSON.parse(raw);
            if (parsed.sub?.endpoint) {
                out.push(parsed.sub);
            } else if (parsed.iv && parsed.ct) {
                const decrypted = JSON.parse(await aesGcmDecrypt(env.SUBS_ENC_KEY, parsed.iv, parsed.ct));
                if (decrypted.sub?.endpoint) out.push(decrypted.sub);
            }
        } catch { }
    }
    return out;
}

async function sendToAllSubscriptions(env, payload, subs = null) {
    subs = subs || await listSubscriptions(env);
    const results = { total: subs.length, sent: 0, failed: 0, errors: [] };
    for (const sub of subs) {
        try {
            await sendNotification(sub, JSON.stringify(payload));
            results.sent++;
        } catch (e) {
            results.failed++;
            results.errors.push({ endpoint: sub.endpoint, error: e?.message || String(e) });
            if (e?.status === 404 || e?.status === 410) {
                const key = await sha256hex(sub.endpoint);
                await env.SUBS.delete(key).catch(() => {});
            }
        }
    }
    return results;
}

// ---------------------------------------------------------------------------
// Ingestion Pipeline (Storage, AI Reranking & Push)
// ---------------------------------------------------------------------------
function deriveItemKey(item) {
    return item.itemId || item.link || `${item.title}::${item.publishedAt || ''}`;
}

function filterUnseenItems(sourceKey, items, lastKey = '', historyIds = null) {
    const list = asArray(items).filter(Boolean);
    if (lastKey) {
        const idx = list.findIndex(it => deriveItemKey(it) === lastKey);
        if (idx >= 0) return list.slice(idx + 1);
    }
    const now = Date.now();
    return list.filter(it => {
        const k = deriveItemKey(it);
        const pub = it.publishedAt ? Date.parse(it.publishedAt) : NaN;
        return k && !historyIds?.has(`${sourceKey}:${k}`) && (!Number.isFinite(pub) || (now - pub) <= HISTORY_RETENTION_MS);
    });
}

function splitAiRules(aiRules = []) {
    const posRules = [];
    const negRules = [];
    for (const raw of aiRules) {
        const r = String(raw || '').trim();
        if (!r) continue;
        if (r.startsWith('!') || r.startsWith('-')) {
            const rule = r.slice(1).trim();
            if (rule) negRules.push(rule);
        } else {
            const rule = r.replace(/^\+/, '').trim();
            if (rule) posRules.push(rule);
        }
    }
    return { posRules, negRules };
}

async function rankItemsWithAI(env, query, items) {
    const scores = new Map();
    if (!query || !env?.AI || !items.length) return scores;
    try {
        const CHUNK_SIZE = 25;
        for (let i = 0; i < items.length; i += CHUNK_SIZE) {
            const chunk = items.slice(i, i + CHUNK_SIZE);
            const contexts = chunk.map(it => ({
                text: (it.title || '').trim() || 'Untitled'
            }));
            const rankRes = await env.AI.run('@cf/baai/bge-reranker-base', { query, contexts });
            const list = Array.isArray(rankRes) ? rankRes : (rankRes?.response || rankRes?.result || []);
            for (const r of list) {
                const idx = typeof r?.index === 'number' ? r.index : r?.id;
                if (typeof idx === 'number' && typeof r?.score === 'number') {
                    scores.set(i + idx, r.score);
                }
            }
        }
    } catch (e) {
        console.error(`[AI Rerank] Failed for "${query}":`, e);
    }
    return scores;
}

async function evaluateItemsWithAI(env, aiRules, items) {
    if (!aiRules?.length || !items.length || !env?.AI) return items.map(() => true);
    const { posRules, negRules } = splitAiRules(aiRules);
    if (!posRules.length && !negRules.length) return items.map(() => true);

    const [posScoresList, negScoresList] = await Promise.all([
        Promise.all(posRules.map(rule => rankItemsWithAI(env, rule, items))),
        Promise.all(negRules.map(rule => rankItemsWithAI(env, rule, items)))
    ]);

    const POS_THRESHOLD = 0.20;
    const NEG_THRESHOLD = 0.35;

    return items.map((_, idx) => {
        let maxPos = 0;
        for (const scores of posScoresList) {
            const s = scores.get(idx) ?? 0;
            if (s > maxPos) maxPos = s;
        }
        const passPos = posRules.length === 0 || maxPos >= POS_THRESHOLD;

        let maxNeg = 0;
        for (const scores of negScoresList) {
            const s = scores.get(idx) ?? 0;
            if (s > maxNeg) maxNeg = s;
        }
        const isBlocked = negRules.length > 0 && maxNeg >= NEG_THRESHOLD;

        return passPos && (!isBlocked || (posRules.length > 0 && (maxPos - maxNeg) > 0.15));
    });
}

async function ingestSourceFeed(env, source, itemsOrText, opts = {}) {
    const items = typeof itemsOrText === 'string'
        ? await parseFeedItems(itemsOrText, source)
        : asArray(itemsOrText);

    const sourceKey = source.sourceKey || 'unknown';
    const results = { sourceKey, total: items.length, processed: 0, sent: 0, failed: 0, errors: [] };
    if (!items.length) return results;

    const lastKey = await env.SUBS.get(`pointer:${sourceKey}`) || '';
    const history = JSON.parse(await env.SUBS.get(HISTORY_KEY) || '[]');
    const historyIds = new Set(history.map(it => it.id));

    const unseen = filterUnseenItems(sourceKey, items, lastKey, historyIds);
    results.total = unseen.length;
    if (!unseen.length) return results;

    const cfg = DEFAULT_RSS_SOURCES.find(f => f.sourceKey.toLowerCase() === sourceKey.toLowerCase());
    const latestKey = deriveItemKey(unseen[unseen.length - 1]) || null;

    // Stage 1: Fast ignore filtering
    const candidates = [];
    for (const item of unseen) {
        const key = deriveItemKey(item);
        if (!key) continue;
        const titleText = (item.title || '').toLowerCase();
        if (cfg?.ignore?.length && cfg.ignore.some(kw => titleText.includes(kw.toLowerCase()))) {
            continue;
        }
        candidates.push(item);
    }

    // Stage 2: AI evaluation
    let passedItems = candidates;
    if (cfg?.ai?.length && candidates.length) {
        const passFlags = await evaluateItemsWithAI(env, cfg.ai, candidates);
        passedItems = candidates.filter((_, idx) => passFlags[idx]);
    }

    const newItems = [];
    const pushItems = [];

    for (const item of passedItems) {
        const key = deriveItemKey(item);
        const notiBody = item.notiBody || item.title || '';
        const titleText = (item.title || '').toLowerCase();
        const bodyText = (notiBody || '').toLowerCase();

        const historyItem = {
            id: `${sourceKey}:${key}`,
            sourceKey,
            title: item.title || '',
            content: item.content || '',
            link: item.link || '',
            imageUrl: item.imageUrl || '',
            publishedAt: item.publishedAt || '',
            notiTitle: item.notiTitle || '',
            notiBody,
            createdAt: new Date().toISOString()
        };

        newItems.push(historyItem);
        results.processed++;

        // Stage 3: Push filtering
        if (!cfg?.push?.length || cfg.push.some(kw => titleText.includes(kw.toLowerCase()) || bodyText.includes(kw.toLowerCase()))) {
            pushItems.push(historyItem);
        }
    }

    if (newItems.length) {
        const now = Date.now();
        const newIds = new Set(newItems.map(h => h.id));
        const nextHistory = [
            ...newItems.toReversed(),
            ...history.filter(it => !newIds.has(it.id) && (now - Date.parse(it.createdAt)) <= HISTORY_RETENTION_MS)
        ].slice(0, HISTORY_LIMIT);
        await env.SUBS.put(HISTORY_KEY, JSON.stringify(nextHistory));
    }

    if ((opts.updateLastSeen ?? true) && latestKey) {
        await env.SUBS.put(`pointer:${sourceKey}`, latestKey);
    }

    if (pushItems.length) {
        const subs = await listSubscriptions(env);
        for (const item of pushItems) {
            const r = await sendToAllSubscriptions(env, buildNotificationPayload(item, env), subs);
            results.sent += r.sent || 0;
            results.failed += r.failed || 0;
            if (r.errors?.length) results.errors.push(...r.errors);
        }
    }

    return results;
}

async function fetchFeedPreview(feedUrl) {
    const res = await fetch(feedUrl, {
        headers: { 'User-Agent': 'Attention-Worker/1.0', Accept: 'application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.1' }
    });
    return { status: res.status, text: await res.text() };
}

// ---------------------------------------------------------------------------
// QWeather Weather Alerts
// ---------------------------------------------------------------------------
const buildQWeatherSource = env => env.QWEATHER_LOCATION && (env.QWEATHER_PRIVATE_KEY || env.qweather_key) ? { sourceKey: 'Weather', location: env.QWEATHER_LOCATION } : null;

async function fetchQWeatherHourlyForecast(env, location) {
    const res = await fetch(`https://${QWEATHER_API_HOST}/v7/weather/24h?location=${encodeURIComponent(location)}`, {
        headers: { Authorization: await buildQWeatherAuthorizationHeader(env) }
    });
    const data = res.ok && await res.json();
    if (!data || data.code !== '200' || !Array.isArray(data.hourly)) throw new Error(`QWeather failed: ${res.status}/${data?.code}`);
    return data;
}

function buildRainAlertItem(forecast) {
    const rainy = forecast.hourly.slice(0, 6).find(h => Number(h.precip || 0) > 0 || (Number(h.pop || 0) > 0 && /(雨|雷阵雨|阵雨|rain|shower|drizzle|thunder|storm)/i.test(h.text)));
    if (!rainy) return null;

    let time = rainy.fxTime;
    try {
        time = new Intl.DateTimeFormat('en-GB', { timeZone: SHANGHAI_TZ, hour: '2-digit', minute: '2-digit', hour12: false, month: 'numeric', day: 'numeric' }).format(new Date(time));
    } catch { }

    const details = [rainy.text, rainy.pop && `PoP ${rainy.pop}%`, Number(rainy.precip || 0) > 0 && `Precip ${rainy.precip} mm`].filter(Boolean).join(' · ');
    const summary = `Weather expected by ${time}. ${details}`;

    return {
        title: 'Weather', content: `<p>${summary}</p>`, notiBody: summary,
        link: '', imageUrl: '', itemId: rainy.fxTime, publishedAt: rainy.fxTime
    };
}

async function processQWeatherRainAlert(env) {
    const source = buildQWeatherSource(env);
    if (!source) return { skipped: true, reason: 'missing_qweather_location' };
    const forecast = await fetchQWeatherHourlyForecast(env, source.location);
    const item = buildRainAlertItem(forecast);
    if (!item) return { skipped: true, reason: 'no_rain_6h', sourceKey: source.sourceKey };
    return ingestSourceFeed(env, source, [item], { updateLastSeen: true });
}

// ---------------------------------------------------------------------------
// HTTP Response & Routing Handlers
// ---------------------------------------------------------------------------
function json(data, status = 200) {
    return new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
    });
}

async function handleConfig(request, env) {
    return json({
        vapidPublicKey: env.VAPID_PUBLIC_KEY || ''
    });
}

async function handleHistory(request, env, ctx, url) {
    const now = Date.now();
    const rawHistory = JSON.parse(await env.SUBS.get(HISTORY_KEY) || '[]');
    let items = rawHistory.filter(it => (now - Date.parse(it.createdAt)) <= HISTORY_RETENTION_MS);

    const since = url.searchParams.get('since');
    if (since) {
        const sinceTime = Date.parse(since);
        if (Number.isFinite(sinceTime)) {
            items = items.filter(it => Date.parse(it.createdAt) > sinceTime);
        }
    }
    return json({ ok: true, items });
}

async function handleSubscribe(request, env) {
    const sub = await request.json().catch(() => null);
    if (!sub?.endpoint) return new Response('Bad Request', { status: 400 });

    const key = await sha256hex(sub.endpoint);
    const { iv, ct } = await aesGcmEncrypt(env.SUBS_ENC_KEY, JSON.stringify({ sub, created: Date.now() }));
    await env.SUBS.put(key, JSON.stringify({ iv, ct }));
    return json({ status: 'ok' });
}

async function handleUnsubscribe(request, env) {
    const body = await request.json().catch(() => null);
    if (!body?.endpoint) return new Response('Bad Request', { status: 400 });
    const key = await sha256hex(body.endpoint);
    await env.SUBS.delete(key);
    return json({ status: 'deleted' });
}

async function handleRssSend(request, env) {
    if ((request.headers.get('x-api-key') || '') !== env.SEND_API_KEY) return new Response('Unauthorized', { status: 401 });
    const body = await request.json().catch(() => ({}));
    const cfg = body.sourceKey
        ? DEFAULT_RSS_SOURCES.find(f => f.sourceKey.toLowerCase() === String(body.sourceKey).toLowerCase())
        : DEFAULT_RSS_SOURCES.find(f => f.feedUrl === body.url);
    const feedUrl = cfg?.feedUrl || body.url || '';
    if (!feedUrl) return new Response('Missing feed URL or sourceKey', { status: 400 });

    const preview = await fetchFeedPreview(feedUrl);
    if (preview.status < 200 || preview.status >= 300) return json({ ok: false, status: preview.status, error: 'Feed fetch failed' }, 502);

    const result = await ingestSourceFeed(env, cfg || { sourceKey: feedUrl }, preview.text, { updateLastSeen: true });
    return json({ ok: result.failed === 0, ...result }, result.failed === 0 ? 200 : 207);
}

// ---------------------------------------------------------------------------
// Main Worker Export
// ---------------------------------------------------------------------------
const ROUTES = {
    'GET /config': handleConfig,
    'GET /history': handleHistory,
    'POST /subscribe': handleSubscribe,
    'POST /unsubscribe': handleUnsubscribe,
    'POST /rss/send': handleRssSend
};

export default {
    async fetch(request, env, ctx) {
        initializeVapid(env);

        const url = new URL(request.url);
        const handler = ROUTES[`${request.method} ${url.pathname}`];
        if (handler) return handler(request, env, ctx, url);

        return env.ASSETS.fetch(request);
    },

    async scheduled(controller, env, ctx) {
        initializeVapid(env);
        const hour = new Date(controller.scheduledTime || Date.now()).getUTCHours();
        ctx?.waitUntil?.((async () => {
            try {
                if (cronHourMatch(WEATHER_ALERT_CRON, hour)) {
                    await processQWeatherRainAlert(env);
                }
            } catch (e) {
                console.error('Weather check failed', e);
            }
            for (const cfg of DEFAULT_RSS_SOURCES) {
                if (!(cfg.crons || []).some((expr) => cronHourMatch(expr, hour))) continue;
                try {
                    const prev = await fetchFeedPreview(cfg.feedUrl);
                    if (prev.status >= 200 && prev.status < 300) {
                        await ingestSourceFeed(env, cfg, prev.text);
                    }
                } catch (e) {
                    console.error(`Scheduled failed: ${cfg.sourceKey}`, e);
                }
            }
        })());
    }
};
