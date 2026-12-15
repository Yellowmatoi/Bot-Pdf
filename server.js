require("dotenv").config();
const { cropDocument } = require("./docscan");
const express = require("express");
const crypto = require("crypto");
const sharp = require("sharp");
const { PDFDocument } = require("pdf-lib");

const clean = (v) => (v || "").replace(/[^\x21-\x7E]/g, "");
const PORT = process.env.PORT || 3000;
const VERIFY_TOKEN = clean(process.env.VERIFY_TOKEN);
const APP_SECRET = clean(process.env.APP_SECRET);
const WA_TOKEN = clean(process.env.WA_TOKEN);
const PHONE_NUMBER_ID = clean(process.env.PHONE_NUMBER_ID);


const GRAPH = "https://graph.facebook.com/v21.0";
const auth = { Authorization: `Bearer ${WA_TOKEN}` };
const SCAN_MODE = process.env.SCAN_MODE || "bw";
const MAX_IMAGES = 30;
const SESSION_TTL = 30 * 60 * 1000;
const AUTO_DELAY = 6000;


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
  const expected = "sha256=" + crypto.createHmac("sha256", APP_SECRET).update(req.rawBody).digest("hex");
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    console.error("Assinatura inválida");
    return res.sendStatus(401);
  }
  res.sendStatus(200);

  const msg = req.body.entry?.[0]?.changes?.[0]?.value?.messages?.[0];
  if (!msg || processed.has(msg.id)) return;
  console.log("Mensagem:", msg.type);

  if (msg.type === "image") addImage(msg).catch((e) => console.error("Erro:", e));
  else if (msg.type === "text") handleText(msg).catch((e) => console.error("Erro:", e));
  else console.log("Tipo ignorado:", msg.type); // sem resposta
});

const HELP = "Envie suas imagens e o PDF é gerado automaticamente. Digite *.pdf* para gerar na hora ou *.limpar* para descartar.";

function touch(from) {
  let s = sessions.get(from);
  if (!s) { s = { images: [], pending: 0, timer: null, ackTimer: null }; sessions.set(from, s); }
  clearTimeout(s.timer);
  s.timer = setTimeout(() => sessions.delete(from), SESSION_TTL);
  return s;
}

async function scanImage(input) {
  let base;
  try {
    if (process.env.AUTO_CROP === "off") throw new Error("recorte desligado");
    base = (await cropDocument(input)).buf; // recorta e endireita; se não achar o papel, devolve a foto inteira
  } catch (e) {
    if (e.message !== "recorte desligado") console.error("Recorte falhou, usando foto inteira:", e.message);
    base = await sharp(input).rotate().resize({ width: 1600, height: 1600, fit: "inside", withoutEnlargement: true }).toBuffer();
  }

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
  return sharp(flat).normalise({ lower: 2, upper: 70 }).sharpen().jpeg({ quality: 85 }).toBuffer();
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
    s.images.push({ ts: Number(msg.timestamp), bytes: jpg });
  } finally {
    s.pending--;
  }

  // só agenda quando não há mais imagem sendo baixada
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
  const m = text.match(/^[.,]\s*(pdf|limpar)$/);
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

app.listen(PORT, () => console.log(`Rodando na porta ${PORT}`));