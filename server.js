require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const sharp = require("sharp");
const { PDFDocument } = require("pdf-lib");

// ---------- configuração ----------
const clean = (v) => (v || "").replace(/[^\x21-\x7E]/g, ""); // remove espaços e caracteres invisíveis
const PORT = process.env.PORT || 3000;
const VERIFY_TOKEN = clean(process.env.VERIFY_TOKEN);
const APP_SECRET = clean(process.env.APP_SECRET);
const WA_TOKEN = clean(process.env.WA_TOKEN);
const PHONE_NUMBER_ID = clean(process.env.PHONE_NUMBER_ID);

const GRAPH = "https://graph.facebook.com/v21.0";
const auth = { Authorization: `Bearer ${WA_TOKEN}` };
const SCAN_MODE = process.env.SCAN_MODE || "bw"; // "bw" (cinza limpo), "text" (P&B puro) ou "color"
const AUTO_CROP = process.env.AUTO_CROP !== "off"; // AUTO_CROP=off desliga o recorte
// API de digitalização (TextIn): só é usada se as duas credenciais estiverem definidas
const TEXTIN_APP_ID = clean(process.env.TEXTIN_APP_ID);
const TEXTIN_SECRET_CODE = clean(process.env.TEXTIN_SECRET_CODE);
const TEXTIN_URL = process.env.TEXTIN_URL || "https://api.textin.com/ai/service/v1/crop_enhance_image";
// -1 = a API só recorta/endireita e o tratamento é feito aqui (SCAN_MODE);
//  3 = preto e branco, 5 = remove sombra, 2 = melhora e nitidez (a API devolve o resultado final)
const TEXTIN_ENHANCE_MODE = Number(process.env.TEXTIN_ENHANCE_MODE ?? -1);
const USE_API = Boolean(TEXTIN_APP_ID && TEXTIN_SECRET_CODE);
const MAX_IMAGES = 30;
const SESSION_TTL = 30 * 60 * 1000;
const AUTO_DELAY = 6000; // ms sem imagem nova antes de gerar o PDF sozinho

const HELP =
  "Envie suas imagens e o PDF é gerado automaticamente. Digite *.pdf* para gerar na hora ou *.limpar* para descartar.";

// ---------- servidor ----------
const app = express();
app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } }));

app.get("/", (_req, res) => res.send("ok"));

app.get("/webhook", (req, res) => {
  const { "hub.mode": mode, "hub.verify_token": token, "hub.challenge": challenge } = req.query;
  if (mode === "subscribe" && token === VERIFY_TOKEN) return res.status(200).send(challenge);
  res.sendStatus(403);
});

const processed = new Set();
const sessions = new Map();

app.post("/webhook", (req, res) => {
  const sig = req.get("x-hub-signature-256") || "";
  const expected = "sha256=" + crypto.createHmac("sha256", APP_SECRET).update(req.rawBody || "").digest("hex");
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    console.error("Assinatura inválida");
    return res.sendStatus(401);
  }
  res.sendStatus(200);

  const msg = req.body.entry?.[0]?.changes?.[0]?.value?.messages?.[0];
  if (!msg || processed.has(msg.id)) return;
  if (processed.size > 5000) processed.clear();
  processed.add(msg.id);

  if (msg.type === "image") addImage(msg).catch((e) => console.error("Erro:", e));
  else if (msg.type === "text") handleText(msg).catch((e) => console.error("Erro:", e));
  // outros tipos: ignora sem responder
});

// ---------- sessões ----------
function touch(from) {
  let s = sessions.get(from);
  if (!s) { s = { images: [], pending: 0, fast: false, timer: null, ackTimer: null }; sessions.set(from, s); }
  clearTimeout(s.timer);
  s.timer = setTimeout(() => sessions.delete(from), SESSION_TTL);
  return s;
}

async function addImage(msg) {
  const s = touch(msg.from);
  const caption = (msg.image.caption || "").trim().toLowerCase();
  if (/^[.,]\s*pdf$/.test(caption)) s.fast = true; // legenda .pdf = não esperar tanto

  if (s.images.length >= MAX_IMAGES) {
    return sendText(msg.from, `Limite de ${MAX_IMAGES} imagens. Digite *.pdf* para gerar.`);
  }

  clearTimeout(s.ackTimer); // chegou imagem nova: cancela a geração agendada
  s.pending++;
  try {
    const meta = await (await fetch(`${GRAPH}/${msg.image.id}`, { headers: auth })).json();
    const img = await fetch(meta.url, { headers: auth });
    const jpg = await scanImage(Buffer.from(await img.arrayBuffer()));
    console.log(`Imagem digitalizada (${SCAN_MODE}) - ${Math.round(jpg.length / 1024)} KB`);
    s.images.push({ ts: Number(msg.timestamp), bytes: jpg });
  } finally {
    s.pending--;
  }

  // só agenda quando não há mais imagem sendo processada
  if (s.pending === 0) {
    clearTimeout(s.ackTimer);
    const delay = s.fast ? 2000 : AUTO_DELAY;
    s.ackTimer = setTimeout(() => finalize(msg.from, s).catch((e) => console.error("Erro:", e)), delay);
  }
}

async function finalize(from, s) {
  if (sessions.get(from) !== s || !s.images.length) return; // já limpa ou finalizada
  sessions.delete(from);
  clearTimeout(s.timer);
  clearTimeout(s.ackTimer);
  try {
    await buildAndSendPdf(from, s.images);
  } catch (e) {
    console.error("Falha ao gerar/enviar PDF:", e);
    await sendText(from, "Erro ao gerar o PDF. Envie as imagens novamente.");
  }
}

async function handleText(msg) {
  const text = msg.text.body.trim().toLowerCase();
  const m = text.match(/^[.,]\s*(pdf|limpar)$/); // .pdf  ,pdf  .limpar  ,limpar
  const cmd = m?.[1];
  const s = sessions.get(msg.from);

  if (cmd === "limpar") {
    if (s) {
      clearTimeout(s.timer);
      clearTimeout(s.ackTimer);
      sessions.delete(msg.from);
    }
    return sendText(msg.from, "Imagens descartadas.");
  }

  if (cmd === "pdf") {
    if (!s || !s.images.length) return sendText(msg.from, "Você ainda não enviou nenhuma imagem.");
    return finalize(msg.from, s);
  }

  return sendText(msg.from, HELP);
}

// ---------- digitalização (recorte + tratamento) ----------
// chama a API: recorta na borda do papel e corrige a página curva
async function textinCropEnhance(input) {
  // aplica a rotação EXIF e limita o tamanho antes de enviar (o JPEG gerado não carrega metadados)
  const body = await sharp(input)
    .rotate()
    .resize({ width: 2000, height: 2000, fit: "inside", withoutEnlargement: true })
    .jpeg({ quality: 92 })
    .toBuffer();
  const qs = new URLSearchParams({
    crop_image: "1",
    dewarp_image: "1",
    deblur_image: "0",
    only_position: "0",
    enhance_mode: String(TEXTIN_ENHANCE_MODE),
  });
  const res = await fetch(`${TEXTIN_URL}?${qs}`, {
    method: "POST",
    headers: {
      "x-ti-app-id": TEXTIN_APP_ID,
      "x-ti-secret-code": TEXTIN_SECRET_CODE,
      "Content-Type": "application/octet-stream",
    },
    body,
    signal: AbortSignal.timeout(25000),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok || json.code !== 200) {
    throw new Error(`HTTP ${res.status} code=${json.code} ${json.message || json.msg || ""}`.trim());
  }
  const img = json.result?.image_list?.[0]?.image;
  if (!img) throw new Error("resposta sem imagem");
  return Buffer.from(img.includes("base64,") ? img.split("base64,")[1] : img, "base64");
}

async function scanImage(input) {
  let base = null;
  let apiFinal = false; // true = a API já aplicou o tratamento final

  if (USE_API) {
    try {
      base = await textinCropEnhance(input);
      apiFinal = TEXTIN_ENHANCE_MODE !== -1;
      console.log("API TextIn: ok");
    } catch (e) {
      console.error("API de digitalização falhou, usando o processamento local:", e.message);
    }
  }

  if (!base) {
    try {
      if (!AUTO_CROP) throw new Error("recorte desligado");
      base = (await cropDocument(input)).buf; // se não achar o papel, devolve a foto inteira
    } catch (e) {
      if (e.message !== "recorte desligado") console.error("Recorte falhou, usando foto inteira:", e.message);
      base = await sharp(input)
        .rotate()
        .resize({ width: 1600, height: 1600, fit: "inside", withoutEnlargement: true })
        .toBuffer();
    }
  }

  if (apiFinal) {
    return sharp(base)
      .resize({ width: 2000, height: 2000, fit: "inside", withoutEnlargement: true })
      .jpeg({ quality: 90 })
      .toBuffer();
  }

  // "iluminação" do papel = versão muito borrada; dividir a foto por ela remove sombras
  if (SCAN_MODE === "color") {
    const invBlur = await sharp(base).grayscale().blur(30).negate().toColourspace("srgb").toBuffer();
    return sharp(base)
      .composite([{ input: invBlur, blend: "colour-dodge" }])
      .normalise({ lower: 1, upper: 80 })
      .modulate({ saturation: 1.2 })
      .sharpen()
      .jpeg({ quality: 85 })
      .toBuffer();
  }

  const gray = await sharp(base).grayscale().toBuffer();
  const invBlur = await sharp(gray).blur(30).negate().toBuffer();
  const flat = await sharp(gray).composite([{ input: invBlur, blend: "colour-dodge" }]).toBuffer();
  if (SCAN_MODE === "text") return sharp(flat).threshold(185).jpeg({ quality: 90 }).toBuffer(); // P&B puro
  return sharp(flat).normalise({ lower: 2, upper: 70 }).sharpen().jpeg({ quality: 85 }).toBuffer();
}

// ---------- detecção do papel e correção de perspectiva (OpenCV) ----------
let cvPromise;
function getCv() {
  if (!cvPromise) {
    cvPromise = (async () => {
      let cv = require("@techstark/opencv-js"); // carregado só quando necessário
      if (cv instanceof Promise) cv = await cv;
      else if (!cv.Mat) await new Promise((r) => { cv.onRuntimeInitialized = r; });
      return cv;
    })();
  }
  return cvPromise;
}

const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);

// ordena: topo-esq, topo-dir, baixo-dir, baixo-esq
function orderCorners(pts) {
  const sum = pts.map((p) => p.x + p.y);
  const diff = pts.map((p) => p.x - p.y);
  return [
    pts[sum.indexOf(Math.min(...sum))],   // TL
    pts[diff.indexOf(Math.max(...diff))], // TR
    pts[sum.indexOf(Math.max(...sum))],   // BR
    pts[diff.indexOf(Math.min(...diff))], // BL
  ];
}

// acha o papel numa versão reduzida; devolve 4 cantos relativos (0..1) ou null
async function findDocument(cv, buf) {
  const { data, info } = await sharp(buf)
    .resize({ width: 500, height: 500, fit: "inside" })
    .ensureAlpha().raw().toBuffer({ resolveWithObject: true });
  const W = info.width, H = info.height;

  const mats = [];
  const keep = (m) => { mats.push(m); return m; };
  try {
    const src = keep(cv.matFromImageData({ data: new Uint8ClampedArray(data), width: W, height: H }));
    const gray = keep(new cv.Mat());
    cv.cvtColor(src, gray, cv.COLOR_RGBA2GRAY);
    cv.GaussianBlur(gray, gray, new cv.Size(5, 5), 0);

    const edges = keep(new cv.Mat());
    cv.Canny(gray, edges, 50, 150);
    const kernel = keep(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(3, 3)));
    cv.dilate(edges, edges, kernel);

    const contours = keep(new cv.MatVector());
    const hier = keep(new cv.Mat());
    cv.findContours(edges, contours, hier, cv.RETR_LIST, cv.CHAIN_APPROX_SIMPLE);

    let best = null, bestArea = 0;
    for (let i = 0; i < contours.size(); i++) {
      const c = contours.get(i);
      const peri = cv.arcLength(c, true);
      const approx = new cv.Mat();
      cv.approxPolyDP(c, approx, 0.02 * peri, true);
      if (approx.rows === 4 && cv.isContourConvex(approx)) {
        const area = cv.contourArea(approx);
        if (area > bestArea) {
          bestArea = area;
          best = [0, 1, 2, 3].map((k) => ({ x: approx.intPtr(k, 0)[0], y: approx.intPtr(k, 0)[1] }));
        }
      }
      approx.delete(); c.delete();
    }
    // exige que o papel ocupe pelo menos 20% da foto
    if (!best || bestArea < 0.2 * W * H) return null;
    return orderCorners(best).map((p) => ({ x: p.x / W, y: p.y / H }));
  } finally {
    mats.forEach((m) => m.delete());
  }
}

// recorta e endireita; se não achar o documento, devolve a foto inteira
async function cropDocument(buf) {
  const cv = await getCv();
  const base = await sharp(buf)
    .rotate()
    .resize({ width: 1600, height: 1600, fit: "inside", withoutEnlargement: true })
    .toBuffer();
  const rel = await findDocument(cv, base);
  if (!rel) return { buf: base, found: false };

  const { data, info } = await sharp(base).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
  const W = info.width, H = info.height;
  const pts = rel.map((p) => ({ x: p.x * W, y: p.y * H }));

  const outW = Math.round(Math.max(dist(pts[0], pts[1]), dist(pts[3], pts[2])));
  const outH = Math.round(Math.max(dist(pts[0], pts[3]), dist(pts[1], pts[2])));
  if (outW < 200 || outH < 200) return { buf: base, found: false };

  const mats = [];
  const keep = (m) => { mats.push(m); return m; };
  try {
    const src = keep(cv.matFromImageData({ data: new Uint8ClampedArray(data), width: W, height: H }));
    const from = keep(cv.matFromArray(4, 1, cv.CV_32FC2, pts.flatMap((p) => [p.x, p.y])));
    const to = keep(cv.matFromArray(4, 1, cv.CV_32FC2, [0, 0, outW, 0, outW, outH, 0, outH]));
    const M = keep(cv.getPerspectiveTransform(from, to));
    const dst = keep(new cv.Mat());
    cv.warpPerspective(src, dst, M, new cv.Size(outW, outH), cv.INTER_LINEAR, cv.BORDER_REPLICATE);
    const margin = Math.max(2, Math.round(0.008 * Math.min(outW, outH))); // tira a franja da mesa nas bordas
    const out = await sharp(Buffer.from(dst.data), { raw: { width: outW, height: outH, channels: 4 } })
      .removeAlpha()
      .extract({ left: margin, top: margin, width: outW - 2 * margin, height: outH - 2 * margin })
      .jpeg({ quality: 92 })
      .toBuffer();
    return { buf: out, found: true };
  } finally {
    mats.forEach((m) => m.delete());
  }
}

// ---------- PDF e envio ----------
async function buildAndSendPdf(to, images) {
  images.sort((a, b) => a.ts - b.ts);
  const pdf = await PDFDocument.create();
  for (const { bytes } of images) {
    const emb = await pdf.embedJpg(bytes);
    const land = emb.width > emb.height;
    const [pw, ph, m] = land ? [842, 595, 20] : [595, 842, 20];
    const { width, height } = emb.scaleToFit(pw - m * 2, ph - m * 2);
    pdf.addPage([pw, ph]).drawImage(emb, { x: (pw - width) / 2, y: (ph - height) / 2, width, height });
  }
  const pdfBytes = await pdf.save();

  const form = new FormData();
  form.append("messaging_product", "whatsapp");
  form.append("type", "application/pdf");
  form.append("file", new Blob([pdfBytes], { type: "application/pdf" }), "imagens.pdf");
  const up = await (await fetch(`${GRAPH}/${PHONE_NUMBER_ID}/media`, { method: "POST", headers: auth, body: form })).json();
  if (!up.id) throw new Error("Upload falhou: " + JSON.stringify(up));

  await send(to, { type: "document", document: { id: up.id, filename: "imagens.pdf" } });
}

const sendText = (to, body) => send(to, { type: "text", text: { body } });

async function send(to, payload) {
  const r = await fetch(`${GRAPH}/${PHONE_NUMBER_ID}/messages`, {
    method: "POST",
    headers: { ...auth, "Content-Type": "application/json" },
    body: JSON.stringify({ messaging_product: "whatsapp", to, ...payload }),
  });
  if (!r.ok) console.error("Erro ao enviar:", await r.text());
}

app.listen(PORT, () =>
  console.log(`Rodando na porta ${PORT} | versão: digitalização | modo=${SCAN_MODE} | recorte=${AUTO_CROP ? "on" : "off"} | api=${USE_API ? "TextIn (enhance " + TEXTIN_ENHANCE_MODE + ")" : "off"}`)
);