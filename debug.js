// ---------------------------------------------------------------------------
// Debug-only HTTP endpoints
// ---------------------------------------------------------------------------
// Bundled only when [define] ENABLE_DEBUG_ROUTES = "true" in wrangler.toml.
// When "false", esbuild tree-shakes this entire module out of the Worker bundle.

const json = (data, status = 200) => new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
});

async function handlePushTest(request, env, ctx, url, deps) {
    deps.initializeVapid(env);
    const subs = await deps.listSubscriptions(env);
    const targetUrl = url.searchParams.get('u') || 'https://example.com';
    const title = url.searchParams.get('title') || 'example test';
    const body = url.searchParams.get('body') || 'example test';
    const item = {
        title,
        notiTitle: title,
        notiBody: body,
        link: targetUrl
    };
    const payload = deps.buildNotificationPayload(item, env);
    const r = await deps.sendToAllSubscriptions(env, payload, subs);
    return json({ ok: true, subsCount: subs.length, sent: r.sent, failed: r.failed, errors: r.errors, payload });
}

async function handleDebugAi(request, env, ctx, url) {
    const query = (url.searchParams.get('query') || url.searchParams.get('q') || '').trim();
    const rawTitles = url.searchParams.get('titles') || url.searchParams.get('title') || '';
    const titles = rawTitles.split(/[|;]/).map(s => s.trim()).filter(Boolean).slice(0, 25);
    if (!query || !titles.length || !env?.AI) return json({ ok: false, error: 'missing query/titles or AI binding' }, 400);
    const contexts = titles.map(t => ({ text: t }));
    let raw = null, error = null;
    try { raw = await env.AI.run('@cf/baai/bge-reranker-base', { query, contexts }); }
    catch (e) { error = e?.message || String(e); }
    const list = Array.isArray(raw) ? raw : (raw?.response || raw?.result || raw?.data || []);
    const parsed = list.map(r => {
        const idxRaw = r?.index ?? r?.id ?? r?.idx;
        const idx = typeof idxRaw === 'number' ? idxRaw : (typeof idxRaw === 'string' && /^\d+$/.test(idxRaw.trim()) ? parseInt(idxRaw, 10) : NaN);
        return { id: idxRaw, idx, text: r?.text, score: r?.score ?? r?.relevance ?? r?.similarity, raw: r };
    });
    const rawScores = titles.map((_, i) => parsed.find(p => p.idx === i)?.score ?? 0);
    console.log(`[Debug-AI] query="${query}" raw=`, JSON.stringify(raw).slice(0, 2000));
    return json({ ok: true, query, titles, raw, parsed, rawScores, error });
}

async function handleDebugEmbed(request, env, ctx, url) {
    const model = (url.searchParams.get('model') || '@cf/google/embeddinggemma-300m').trim();
    const query = (url.searchParams.get('query') || url.searchParams.get('q') || '').trim();
    const rawTitles = url.searchParams.get('titles') || url.searchParams.get('title') || '';
    const titles = rawTitles.split(/[|;]/).map(s => s.trim()).filter(Boolean).slice(0, 25);
    if (!query || !titles.length || !env?.AI) return json({ ok: false, error: 'missing query/titles or AI binding' }, 400);
    let raw = null, error = null;
    try { raw = await env.AI.run(model, { text: [query, ...titles] }); }
    catch (e) { error = e?.message || String(e); }
    let embs = null;
    try {
        const data = raw?.data ?? raw?.response ?? raw?.embedding ?? raw;
        const arrs = Array.isArray(data) ? data : (data?.data ?? data?.embeddings ?? []);
        embs = arrs.map(a => Array.isArray(a) ? a : (a?.embedding ?? a?.data ?? a));
    } catch { }
    const cos = (a, b) => { if (!Array.isArray(a) || !Array.isArray(b) || !a.length || !b.length || a.length !== b.length) return null; let d = 0, na = 0, nb = 0; for (let i = 0; i < a.length; i++) { d += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; } const dn = Math.sqrt(na) * Math.sqrt(nb); return dn ? d / dn : null; };
    const cosines = (embs && embs.length === titles.length + 1) ? titles.map((_, i) => cos(embs[0], embs[i + 1])) : [];
    console.log(`[Debug-Embed] model=${model} raw=`, JSON.stringify(raw).slice(0, 2000));
    return json({ ok: true, model, query, titles, raw, cosines, error });
}

async function handleDebugClassify(request, env, ctx, url, deps) {
    const rawTitles = url.searchParams.get('titles') || url.searchParams.get('title') || '';
    const titles = rawTitles.split(/[|;]/).map(s => s.trim()).filter(Boolean).slice(0, 25);
    if (!titles.length || !env?.AI) return json({ ok: false, error: 'missing titles or AI binding' }, 400);
    const results = [];
    for (const title of titles) {
        try {
            const { prob, rejected, raw } = await deps.classifyIthomeTitle(env, title);
            results.push({ title, prob, rejected, raw });
        } catch (e) {
            results.push({ title, error: e?.message || String(e) });
        }
    }
    return json({
        ok: true,
        model: deps.ithomeModel,
        threshold: deps.ithomeThreshold,
        results
    });
}

const DEBUG_HANDLERS = {
    'GET /push-test': handlePushTest,
    'POST /push-test': handlePushTest,
    'GET /debug-ai': handleDebugAi,
    'GET /debug-embed': handleDebugEmbed,
    'GET /debug-classify': handleDebugClassify
};

export async function handleDebug(request, env, ctx, url, deps) {
    const handler = DEBUG_HANDLERS[`${request.method} ${url.pathname}`];
    return handler ? handler(request, env, ctx, url, deps) : null;
}
