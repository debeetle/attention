import { setVapidDetails, sendNotification } from './webpush.js';
import { buildQWeatherAuthorizationHeader } from './qweather-jwt.js';
import { handleDebug } from './debug.js';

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
            }
        })
        .transform(new Response(cleanedContent, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
        .text().catch(() => '');

    const title = cleanText(base.title);
    // Derive the notification body from the transformed HTML (same source as
    // `content`).
    const rawText = cleanText(transformed.replace(/<[^>]+>/g, ' '));
    const body = (sentences > 0 ? truncateSentences(rawText, sentences) : rawText) || title;

    return {
        sourceKey,
        title,
        link: base.link,
        content: emptyContent ? '' : (transformed || '').trim(),
        // Prefix-only title (e.g. "Pai", "Dyk"); the article title stays in
        // the body, matching the other sources' notification style.
        notiTitle: notiPrefix || title,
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
            notiTitle: 'IThome',
            notiBody: title,
            imageUrl: '',
            itemId: base.itemId,
            publishedAt: base.publishedAt
        };
    },

    'picture of the day': async (base, sourceKey) => {
        const item = await extractStandardFeedItem(base, sourceKey, { sentences: 1, emptyContent: true });
        item.notiTitle = 'Potd';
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
            notiTitle: 'Otd',
            notiBody: [title, text].filter(Boolean).join(' — '),
            imageUrl,
            itemId: base.itemId,
            publishedAt: base.publishedAt
        };
    },

    'do you know': (base, sourceKey) =>
        extractStandardFeedItem(base, sourceKey, { sentences: 0, notiPrefix: 'Dyk', maxLi: 3 }),

    'sspai': async (base, sourceKey) => {
        const item = await extractStandardFeedItem(base, sourceKey, { notiPrefix: 'Pai' });
        item.notiBody = item.title || item.notiBody;
        return item;
    }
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
        // Wikimedia's featuredfeed responses carry s-maxage=3600. At 00:00
        // UTC the edge can still serve the pre-rollover copy, so a date-keyed
        // query param forces a fresh origin fetch for the daily feed.
        cacheBust: true,
        crons: ['0 0 * * *']
    },
    {
        sourceKey: 'on this day',
        feedUrl: 'https://en.wikipedia.org/w/api.php?action=featuredfeed&feed=onthisday&feedformat=atom',
        // Wikimedia's featuredfeed responses carry s-maxage=3600. At 00:00
        // UTC the edge can still serve the pre-rollover copy, so a date-keyed
        // query param forces a fresh origin fetch for the daily feed.
        cacheBust: true,
        crons: ['0 0 * * *']
    },
    {
        sourceKey: 'do you know',
        feedUrl: 'https://zh.wikipedia.org/w/api.php?action=featuredfeed&feed=dyk&feedformat=atom',
        // Wikimedia's featuredfeed responses carry s-maxage=3600. At 00:00
        // UTC the edge can still serve the pre-rollover copy, so a date-keyed
        // query param forces a fresh origin fetch for the daily feed.
        cacheBust: true,
        crons: ['0 0 * * *']
    },
    {
        sourceKey: 'sspai',
        feedUrl: 'https://sspai.com/feed',
        ignore: ['派早报'],
        crons: ['0 0,4,8,12 * * *']
    },
    {
        sourceKey: 'ithome',
        feedUrl: 'https://www.ithome.com/rss/',
        // Vehicle launch/marketing is handled by the single Clef-flash
        // question below. Car/brand keywords are intentionally commented out
        // (not deleted) so they can be restored quickly if the model misbehaves:
        // '车', '智驾', '纯电', '混动', '奇瑞', '小鹏', '蔚来', '理想',
        // '比亚迪', '零跑', '吉利', '极氪', '领克', '长城', '法拉第未来',
        // '问界', '智界', '尊界', '享界', '岚图', '追觅', '保时捷',
        ignore: [
            '微博', '抖音', '长城', '快手', '小红书', '券', '补贴', '立减', '红包', '降价', '到手价', '月卡', '年卡', '京东', '淘宝', '拼多多', '电影', '荣耀', '显示器', '风冷', '水冷', 'IT早报'
        ],
        aiFilter: true,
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
// UTC hour. Matching sources run sequentially inside one scheduled() run, so
// they never race on the shared KV history read-modify-write. (Previously,
// overlapping cron expressions fired concurrent scheduled() runs.)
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
    // Cross-origin articles navigate via /?jump=<article> so index.html can
    // preserve `/` in the history stack before replacing to the target URL.
    // In-scope links open in place.
    const baseUrl = getAppBaseUrl(env);
    let navigate = `${baseUrl}/`;
    if (item.link) {
        navigate = item.link.startsWith(baseUrl)
            ? item.link
            : `${baseUrl}/?jump=${encodeURIComponent(item.link)}`;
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
        if (name === HISTORY_KEY || name.startsWith('pointer:') || name.startsWith('staging:') || name.startsWith('debug:')) continue;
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
// Ingestion Pipeline (Storage, Decision Filter & Push)
// ---------------------------------------------------------------------------
function deriveItemKey(item) {
    return item.itemId || item.link || (item.title && item.publishedAt ? `${item.title}::${item.publishedAt}` : '');
}

function filterUnseenItems(sourceKey, items, lastKey = '', historyIds = null) {
    const list = asArray(items).filter(Boolean);
    let candidates = list;
    if (lastKey) {
        const idx = list.findIndex(it => deriveItemKey(it) === lastKey);
        if (idx >= 0) candidates = list.slice(idx + 1);
    }
    const now = Date.now();
    return candidates.filter(it => {
        const k = deriveItemKey(it);
        const pub = it.publishedAt ? Date.parse(it.publishedAt) : NaN;
        return k && !historyIds?.has(`${sourceKey}:${k}`) && (!Number.isFinite(pub) || (now - pub) <= HISTORY_RETENTION_MS);
    });
}

// ---------------------------------------------------------------------------
// ithome AI filter (one Clef-flash yes/no decision)
// ---------------------------------------------------------------------------
const ITHOME_AI_MODEL = '@cf/cloudflare/clef-flash';
const ITHOME_AI_THRESHOLD = 0.6;
const ITHOME_AI_QUESTION = {
    type: 'noul',
    instructions: '判定该新闻是否属于新品上市营销',
    criteria: {
        true: '新品上市、发布、预售、开售或交付，主题为售价、配置、优惠或购买引导',
        false: '不属于新品上市营销广告'
    }
};

async function classifyIthomeTitle(env, title) {
    if (!env?.AI) return { prob: null, rejected: false, raw: null };
    const raw = await env.AI.run(ITHOME_AI_MODEL, {
        model: 'clef-flash',
        state: title || '',
        questions: { vehicle_launch_marketing: ITHOME_AI_QUESTION }
    });
    const prob = Number(raw?.answers?.vehicle_launch_marketing?.noul);
    const finite = Number.isFinite(prob);
    return {
        prob: finite ? prob : null,
        rejected: finite && prob >= ITHOME_AI_THRESHOLD,
        raw
    };
}

async function filterIthomeItems(env, items) {
    const rejected = new Array(items.length).fill(false);
    const batchSize = 5;
    for (let start = 0; start < items.length; start += batchSize) {
        const batch = items.slice(start, start + batchSize);
        await Promise.all(batch.map(async (item, offset) => {
            try {
                const result = await classifyIthomeTitle(env, item.title);
                if (!result.rejected) return;
                rejected[start + offset] = true;
                console.log(`[AI Filter] reject "${(item.title || '').slice(0, 80)}" p=${result.prob.toFixed(3)}`);
            } catch (e) {
                // Fail open: a model outage must not silently swallow news.
                console.error('[AI Filter] failed:', e?.message || e);
            }
        }));
    }
    console.log(`[AI Filter] clef-flash: ${rejected.filter(Boolean).length}/${items.length} rejected`);
    return rejected;
}

async function ingestSourceFeed(env, source, itemsOrText, opts = {}) {
    const isReleaseTime = opts.isReleaseTime ?? true;
    const sourceKey = source.sourceKey || 'unknown';
    const stagingKey = `staging:${sourceKey}`;
    const cfg = DEFAULT_RSS_SOURCES.find(f => f.sourceKey.toLowerCase() === sourceKey.toLowerCase());

    const items = typeof itemsOrText === 'string'
        ? (itemsOrText ? await parseFeedItems(itemsOrText, source) : [])
        : asArray(itemsOrText);

    const results = { sourceKey, total: items.length, processed: 0, sent: 0, failed: 0, errors: [] };

    const lastKey = await env.SUBS.get(`pointer:${sourceKey}`) || '';
    const staged = JSON.parse(await env.SUBS.get(stagingKey) || '[]');
    const stagedIds = new Set(staged.map(it => it.id));
    const history = JSON.parse(await env.SUBS.get(HISTORY_KEY) || '[]');
    const historyIds = new Set(history.map(it => it.id));
    const seenIds = new Set([...historyIds, ...stagedIds]);

    const unseen = items.length ? filterUnseenItems(sourceKey, items, lastKey, seenIds) : [];
    results.total = unseen.length;

    let passedItems = [];
    let latestKey = null;

    if (unseen.length) {
        latestKey = deriveItemKey(unseen[unseen.length - 1]) || null;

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

        // Stage 2: Clef-flash vehicle launch/marketing filter. Rejected items
        // are dropped before staging/history.
        passedItems = candidates;
        if (cfg?.aiFilter && candidates.length) {
            const rejected = await filterIthomeItems(env, candidates);
            passedItems = candidates.filter((_, idx) => !rejected[idx]);
        }
    }

    const newItems = [];
    for (const item of passedItems) {
        const key = deriveItemKey(item);
        const notiBody = item.notiBody || item.title || '';

        const historyItem = {
            id: `${sourceKey}:${key}`,
            sourceKey,
            title: item.title || '',
            content: item.content || '',
            link: item.link || '',
            imageUrl: item.imageUrl || '',
            publishedAt: item.publishedAt || '',
            notiTitle: item.notiTitle || item.title || '',
            notiBody,
            createdAt: new Date().toISOString()
        };

        newItems.push(historyItem);
        results.processed++;
    }

    if ((opts.updateLastSeen ?? true) && latestKey) {
        await env.SUBS.put(`pointer:${sourceKey}`, latestKey);
    }

    // Outside release window: save to staging, do NOT write to history, do NOT push
    if (!isReleaseTime) {
        if (newItems.length) {
            await env.SUBS.put(stagingKey, JSON.stringify([...staged, ...newItems]));
        }
        return results;
    }

    // Release window reached: release all staged items + new items
    const allToRelease = [...staged, ...newItems];
    if (!allToRelease.length) {
        return results;
    }

    // 1. Determine items to push
    const toPush = [];
    for (const item of allToRelease) {
        const titleText = (item.title || '').toLowerCase();
        const bodyText = (item.notiBody || '').toLowerCase();
        if (!cfg?.push?.length || cfg.push.some(kw => titleText.includes(kw.toLowerCase()) || bodyText.includes(kw.toLowerCase()))) {
            toPush.push(item);
        }
    }

    if (toPush.length) {
        const subs = await listSubscriptions(env);
        for (const item of toPush) {
            const r = await sendToAllSubscriptions(env, buildNotificationPayload(item, env), subs);
            results.sent += r.sent || 0;
            results.failed += r.failed || 0;
            if (r.errors?.length) results.errors.push(...r.errors);
        }
    }

    // 2. Commit all released items to history
    const now = Date.now();
    const releaseIds = new Set(allToRelease.map(h => h.id));
    const nextHistory = [
        ...allToRelease.toReversed(),
        ...history.filter(it => !releaseIds.has(it.id) && (now - Date.parse(it.createdAt)) <= HISTORY_RETENTION_MS)
    ].slice(0, HISTORY_LIMIT);
    await env.SUBS.put(HISTORY_KEY, JSON.stringify(nextHistory));

    // 3. Clear staging
    if (staged.length) {
        await env.SUBS.delete(stagingKey);
    }

    return results;
}

function isFeedClosed(text) {
    return text.includes('</rss>') || text.includes('</feed>') || text.includes('</rdf:RDF>');
}

function addDailyCacheBust(feedUrl) {
    try {
        const u = new URL(feedUrl);
        // UTC date, not epoch: one fresh origin fetch per day is enough for
        // Wikipedia's daily featured feeds, and a stable key lets the edge
        // coalesce retries within the same day.
        u.searchParams.set('_cb', new Date().toISOString().slice(0, 10));
        return u.toString();
    } catch {
        return feedUrl;
    }
}

async function fetchFeedPreview(feedUrl, opts = {}) {
    const targetUrl = opts.cacheBust ? addDailyCacheBust(feedUrl) : feedUrl;
    const headers = {
        'User-Agent': 'Attention-Worker/1.0',
        Accept: 'application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.1'
    };
    const res = await fetch(targetUrl, { headers });
    if (res.status < 200 || res.status >= 300) return { status: res.status, text: '' };

    let text = await res.text();
    if (!isFeedClosed(text)) {
        const acceptRanges = res.headers.get('accept-ranges');
        const receivedBytes = new TextEncoder().encode(text).length;
        if (acceptRanges === 'bytes' && receivedBytes > 0) {
            const rangeRes = await fetch(targetUrl, {
                headers: { ...headers, Range: `bytes=${receivedBytes}-` }
            });
            if (rangeRes.status === 206) {
                text += await rangeRes.text();
            }
        }
        if (!isFeedClosed(text)) {
            return { status: 502, text: '' };
        }
    }
    return { status: res.status, text };
}

// ---------------------------------------------------------------------------
// QWeather Weather Alerts
// ---------------------------------------------------------------------------
// Migrated from the deprecated WebAPI v7 (/v7/weather/24h) to the current
// hourly forecast API v1 (/weather/v1/hourly/{lat}/{lon}), which requires
// coordinates instead of a LocationID. The LocationID -> coordinate lookup
// (GeoAPI city lookup) result is cached in KV for a week.
const buildQWeatherSource = env => env.QWEATHER_LOCATION && (env.QWEATHER_PRIVATE_KEY || env.qweather_key) ? { sourceKey: 'weather', location: env.QWEATHER_LOCATION } : null;

const QWEATHER_GEO_CACHE_KEY = id => `qweather:geo:${id}`;
const QWEATHER_GEO_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

async function qweatherFetchJson(env, path) {
    const referer = env.APP_BASE_URL ? `${env.APP_BASE_URL}/` : 'https://attention.debeetle.cn.eu.org/';
    const res = await fetch(`https://${QWEATHER_API_HOST}${path}`, {
        headers: {
            Authorization: await buildQWeatherAuthorizationHeader(env),
            Referer: referer
        }
    });
    const data = res.ok && await res.json();
    if (!data || data.code !== '200') throw new Error(`QWeather failed: ${res.status}/${data?.code}`);
    return data;
}

// Resolve the configured LocationID to coordinates + fxLink via GeoAPI,
// caching the result in KV (location config changes rarely).
async function resolveQWeatherLocation(env, locationId) {
    const cacheKey = QWEATHER_GEO_CACHE_KEY(locationId);
    try {
        const cached = await env?.SUBS?.get(cacheKey);
        if (cached) {
            const parsed = JSON.parse(cached);
            if (Date.now() - Date.parse(parsed.cachedAt) < QWEATHER_GEO_CACHE_TTL_MS && parsed.lat && parsed.lon) return parsed;
        }
    } catch { /* KV unavailable: fall through to API */ }

    const data = await qweatherFetchJson(env, `/geo/v2/city/lookup?location=${encodeURIComponent(locationId)}`);
    const loc = Array.isArray(data.location) && data.location[0];
    if (!loc?.lat || !loc?.lon) throw new Error(`QWeather geo lookup failed for ${locationId}`);
    const resolved = { lat: loc.lat, lon: loc.lon, fxLink: loc.fxLink || '', cachedAt: new Date().toISOString() };
    try { await env?.SUBS?.put(cacheKey, JSON.stringify(resolved)); } catch { /* non-fatal */ }
    return resolved;
}

async function fetchQWeatherHourlyForecast(env, geo) {
    const lat = Number(geo.lat).toFixed(2);
    const lon = Number(geo.lon).toFixed(2);
    const data = await qweatherFetchJson(env, `/weather/v1/hourly/${lat}/${lon}?hours=6&localTime=false`);
    if (!Array.isArray(data.hours)) throw new Error('QWeather hourly response missing hours');
    return data;
}

// v1 precipitation type codes: rain / snow / ice / mixed / none / unknown.
// Sleet (rain+snow) counts as rain; ice (freezing rain/hail) does not.
const RAIN_PRECIP_TYPES = new Set(['rain', 'mixed']);
const RAIN_ALERT_DEDUP_MS = 6 * 60 * 60 * 1000;
const RAIN_ALERT_LAST_KEY = 'weather:lastRainAlertAt';

function isRainyHour(h) {
    const precip = Number(h?.precipitation?.amount?.value || 0);
    const pop = Number(h?.precipitation?.probability || 0);
    const type = h?.precipitation?.type || 'unknown';
    // Tightened (same policy as the v7 port): both signals agree
    // (pop>=40% and precip>=0.1 mm), or precipitating with a rain-type
    // confirmation. pop>0 alone (e.g. 1%) does not trigger.
    if (pop >= 0.4 && precip >= 0.1) return true;
    if (precip > 0 && RAIN_PRECIP_TYPES.has(type)) return true;
    return false;
}

function buildRainAlertItem(forecast, geo) {
    const rainy = (forecast.hours || []).slice(0, 6).find(isRainyHour);
    if (!rainy) return null;

    let time = rainy.forecastTime;
    try {
        time = new Intl.DateTimeFormat('en-GB', { timeZone: SHANGHAI_TZ, hour: '2-digit', minute: '2-digit', hour12: false, month: 'numeric', day: 'numeric' }).format(new Date(time));
    } catch { }

    const precip = Number(rainy.precipitation?.amount?.value || 0);
    const pop = Number(rainy.precipitation?.probability || 0);
    const details = [rainy.condition?.text, pop > 0 && `降水概率${Math.round(pop * 100)}%`, precip > 0 && `降水量约${precip} mm`].filter(Boolean).join(', ');
    const summary = `预计${time}有${details}`;

    return {
        title: 'Weather',
        notiTitle: 'Weather',
        content: `<p>${summary}</p>`,
        notiBody: summary,
        link: geo?.fxLink || '',
        imageUrl: '',
        itemId: rainy.forecastTime,
        publishedAt: rainy.forecastTime
    };
}

async function processQWeatherRainAlert(env) {
    const source = buildQWeatherSource(env);
    if (!source) return { skipped: true, reason: 'missing_qweather_location' };
    const geo = await resolveQWeatherLocation(env, source.location);
    const forecast = await fetchQWeatherHourlyForecast(env, geo);
    const item = buildRainAlertItem(forecast, geo);
    if (!item) return { skipped: true, reason: 'no_rain_in_6h', sourceKey: source.sourceKey };
    // Event-level dedup: 6h lookahead + 3h cron overlap means the same
    // rain system can reappear with a new fxTime in the next window.
    // itemId/pointer only dedup the same fxTime. Suppress a second push
    // within 6h of the last pushed alert (persisted as wall-clock time).
    const now = Date.now();
    try {
        const lastRaw = await env?.SUBS?.get(RAIN_ALERT_LAST_KEY);
        const lastAt = lastRaw ? Date.parse(lastRaw) : NaN;
        if (Number.isFinite(lastAt) && now - lastAt < RAIN_ALERT_DEDUP_MS) {
            try { await env.SUBS.put(`pointer:${source.sourceKey}`, item.itemId); } catch { }
            return { skipped: true, reason: 'duplicate_rain_event', sourceKey: source.sourceKey };
        }
    } catch { /* KV unavailable: fail-open, proceed to ingest */ }
    const result = await ingestSourceFeed(env, source, [item], { updateLastSeen: true });
    // Persist only if the ingest actually processed (and thus pushed) it.
    // ingestSourceFeed updates pointer itself; duplicate fxTime inside it
    // returns total 0 and should not refresh the dedup window.
    if (result && (result.processed > 0 || result.sent > 0)) {
        try { await env.SUBS.put(RAIN_ALERT_LAST_KEY, new Date(now).toISOString()); } catch { }
    }
    return result;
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

// ---------------------------------------------------------------------------
// Main Worker Export
// ---------------------------------------------------------------------------
const ROUTES = {
    'GET /config': handleConfig,
    'GET /history': handleHistory,
    'POST /subscribe': handleSubscribe,
    'POST /unsubscribe': handleUnsubscribe
};

export default {
    async fetch(request, env, ctx) {
        initializeVapid(env);

        const url = new URL(request.url);
        const handler = ROUTES[`${request.method} ${url.pathname}`];
        if (handler) return handler(request, env, ctx, url);

        if (ENABLE_DEBUG_ROUTES) {
            const debugResponse = await handleDebug(request, env, ctx, url, {
                initializeVapid,
                listSubscriptions,
                buildNotificationPayload,
                sendToAllSubscriptions,
                classifyIthomeTitle,
                ithomeModel: ITHOME_AI_MODEL,
                ithomeThreshold: ITHOME_AI_THRESHOLD
            });
            if (debugResponse) return debugResponse;
        }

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
                const isScheduledPush = (cfg.crons || []).some((expr) => cronHourMatch(expr, hour));
                // ithome is ingested hourly; its crons only control when staged
                // items are released and pushed.
                const shouldIngest = isScheduledPush || cfg.sourceKey === 'ithome';
                if (!shouldIngest) continue;

                try {
                    const prev = await fetchFeedPreview(cfg.feedUrl, { cacheBust: cfg.cacheBust });
                    const feedText = (prev.status >= 200 && prev.status < 300) ? prev.text : '';
                    if (feedText || isScheduledPush) {
                        await ingestSourceFeed(env, cfg, feedText, { isReleaseTime: isScheduledPush });
                    }
                } catch (e) {
                    console.error(`Scheduled failed: ${cfg.sourceKey}`, e);
                }
            }
        })());
    }
};
