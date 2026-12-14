require("dotenv").config();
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
const MAX_IMAGES = 30;
const SESSION_TTL = 30 * 60 * 1000;
const ACK_DELAY = 7000;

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

  const job = msg.type === "image" ? addImage(msg)
    : msg.type === "text" ? handleText(msg)
      : sendText(msg.from, HELP);
  job.catch((e) => console.error("Erro:", e));
});

const HELP = "Envie suas imagens e depois digite *pdf* para receber tudo em um PDF. Digite *limpar* para recomeçar.";

function touch(from) {
  let s = sessions.get(from);
  if (!s) { s = { images: [], timer: null, ackTimer: null }; sessions.set(from, s); }
  clearTimeout(s.timer);
  s.timer = setTimeout(() => sessions.delete(from), SESSION_TTL);
  return s;
}

async function addImage(msg) {
  const s = touch(msg.from);
  if (s.images.length >= MAX_IMAGES) {
    return sendText(msg.from, `Limite de ${MAX_IMAGES} imagens. Digite *.pdf* para gerar.`);
  }
  const meta = await (await fetch(`${GRAPH}/${msg.image.id}`, { headers: auth })).json();
  const img = await fetch(meta.url, { headers: auth });
  const jpg = await sharp(Buffer.from(await img.arrayBuffer())).rotate().jpeg({ quality: 85 }).toBuffer();

  s.images.push({ ts: Number(msg.timestamp), bytes: jpg });

  // confirmação única: reinicia o timer a cada imagem processada
  clearTimeout(s.ackTimer);
  s.ackTimer = setTimeout(() => {
    if (sessions.get(msg.from) !== s) return; // sessão já limpa ou finalizada
    const n = s.images.length;
    sendText(msg.from, `${n} ${n === 1 ? "imagem recebida" : "imagens recebidas"}. Envie mais ou digite *.pdf*.`)
      .catch((e) => console.error("Erro:", e));
  }, ACK_DELAY);
}

async function handleText(msg) {
  const text = msg.text.body.trim().toLowerCase();
  const m = text.match(/^[.,]\s*(pdf|limpar)$/); // aceita .pdf  ,pdf  . pdf  .limpar  ,limpar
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
    sessions.delete(msg.from);
    clearTimeout(s.timer);
    clearTimeout(s.ackTimer);
    try {
      return await buildAndSendPdf(msg.from, s.images);
    } catch (e) {
      console.error("Falha ao gerar/enviar PDF:", e);
      return sendText(msg.from, "Erro ao gerar o PDF. Tente novamente.");
    }
  }

  return sendText(msg.from, HELP);
}

async function buildAndSendPdf(to, images) {
  images.sort((a, b) => a.ts - b.ts);
  const pdf = await PDFDocument.create();
  for (const { bytes } of images) {
    const emb = await pdf.embedJpg(bytes);
    const [pw, ph, m] = [595, 842, 20];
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