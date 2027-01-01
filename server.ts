import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI } from '@google/genai';
import {
  readDb,
  writeDb,
  createDbBackup,
  UPLOADS_DIR,
  type AdminRecord,
  type AdminInviteRecord,
} from './server/db';
import {
  analyzeMarkazUrl,
  computeNextScheduledSyncPkt,
  fetchAuthorizedFeed,
  generateUniqueSku,
  getPktDateAndTime,
  isSafePublicImageUrl,
  parseCatalogInput,
  runMarkazCatalogImport,
  validateImageUrl,
} from './server/markaz';
import {
  type AuthedRequest,
  authenticateSession,
  createSession,
  extractBearerToken,
  generateOpaqueToken,
  getEnvOwnerPassword,
  hashPassword,
  hashToken,
  hasEnvOwnerOverride,
  isBootstrapAvailable,
  requireAuth,
  requireRoles,
  resolveEnvOwnerPublic,
  revokeSession,
  safeEqualString,
  toPublicAdmin,
  verifyPassword,
} from './server/auth';
import type {
  AdminOverviewStats,
  AdminRole,
  Category,
  MarkazImportRecord,
  NotificationEntry,
  Order,
  OrderItemSnapshot,
  OrderStatus,
  Product,
} from './src/types';

interface RawBodyRequest extends Request {
  rawBody?: Buffer;
}

const app = express();
app.disable('x-powered-by');
app.use(
  express.json({
    limit: '10mb',
    verify: (req, _res, buf) => {
      (req as RawBodyRequest).rawBody = Buffer.from(buf);
    },
  })
);

// Security headers suitable for preview iframe
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Simple per-IP in-memory rate limiter for auth & chat endpoints
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const entry = rateBuckets.get(key);
  if (!entry || entry.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= max) return false;
  entry.count += 1;
  return true;
}

// Serve uploaded product images safely with path confinement
app.get('/uploads/:filename', (req: Request, res: Response) => {
  const rawName = String(req.params.filename || '');
  if (!/^[a-zA-Z0-9_-]+\.(jpg|jpeg|png|webp)$/.test(rawName)) {
    res.status(400).send('Invalid filename');
    return;
  }
  const base = path.resolve(UPLOADS_DIR);
  const resolved = path.resolve(base, rawName);
  if (!resolved.startsWith(base + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).send('Not found');
    return;
  }
  res.sendFile(resolved);
});

function sanitizeText(input: unknown, maxLen = 400): string {
  if (typeof input !== 'string') return '';
  return input.trim().slice(0, maxLen);
}

function isValidImageUrl(url: string): boolean {
  if (!url) return false;
  if (url.startsWith('/assets/') || url.startsWith('/src/assets/') || url.startsWith('/uploads/')) {
    return !url.includes('..');
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function isAllowedWebhookUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '0.0.0.0' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function formatOwnerOrderAlert(order: Order, storeName: string): string {
  const itemLines = order.items
    .map(
      (i) =>
        `• ${i.name}\n  Qty: ${i.quantity} | Unit Price: PKR ${i.unitPrice.toLocaleString('en-PK')} | Line Total: PKR ${i.lineTotal.toLocaleString('en-PK')}`
    )
    .join('\n');

  const deliveryLabel =
    order.deliveryCharge === 0
      ? 'Free (PKR 0)'
      : `PKR ${order.deliveryCharge.toLocaleString('en-PK')}`;

  return [
    `🛒 *${storeName} — NEW ORDER ALERT*`,
    `Order ID: *${order.orderNumber}*`,
    `Date & Time: ${new Date(order.createdAt).toLocaleString('en-PK', { timeZone: 'Asia/Karachi' })} PKT`,
    `Payment Method: Cash on Delivery (COD)`,
    '',
    '*Customer Information:*',
    `Full Name: ${order.customerName}`,
    `Phone Number: ${order.primaryPhone}`,
    order.secondaryPhone ? `Secondary Phone: ${order.secondaryPhone}` : null,
    `Delivery Address (${order.selectedAddressType}): ${order.deliveryAddress}`,
    `City & Province: ${order.city}, ${order.province}${order.postalCode ? ` (${order.postalCode})` : ''}`,
    order.selectedAddressType === 'secondary' ? `Primary Address (on file): ${order.primaryAddress}` : null,
    order.selectedAddressType === 'primary' && order.secondaryAddress ? `Alternate Address: ${order.secondaryAddress}` : null,
    '',
    '*Ordered Products:*',
    itemLines,
    '',
    '*Order Summary:*',
    `Total Order Amount: PKR ${order.subtotal.toLocaleString('en-PK')}`,
    `Delivery Charges: ${deliveryLabel}`,
    `*Final Payable Amount: PKR ${order.totalAmount.toLocaleString('en-PK')}*`,
    '',
    `Special Instructions: ${order.orderNotes ? order.orderNotes : 'None'}`,
  ]
    .filter((line): line is string => line !== null)
    .join('\n');
}

// Lightweight in-memory real-time SSE hub for authenticated admin order dashboards
interface AdminStreamClient {
  id: string;
  res: Response;
}
const adminStreamClients = new Map<string, AdminStreamClient>();

function broadcastAdminEvent(payload: Record<string, unknown>): void {
  const frame = `data: ${JSON.stringify({ ...payload, ts: new Date().toISOString() })}\n\n`;
  for (const [id, client] of adminStreamClients.entries()) {
    try {
      if (client.res.writableEnded || client.res.destroyed) {
        adminStreamClients.delete(id);
        continue;
      }
      client.res.write(frame);
    } catch {
      adminStreamClients.delete(id);
    }
  }
}

function normalizePhoneE164(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (!digits) return '';
  if (digits.startsWith('00')) return digits.slice(2);
  if (digits.startsWith('0') && digits.length === 11) {
    return `92${digits.slice(1)}`;
  }
  return digits;
}

function getWhatsAppConfig(fallbackOwnerPhone: string) {
  const phoneNumberId = (process.env.WHATSAPP_PHONE_NUMBER_ID || '').trim();
  const accessToken = (process.env.WHATSAPP_ACCESS_TOKEN || '').trim();
  const verifyToken = (process.env.WHATSAPP_VERIFY_TOKEN || '').trim();
  const appSecret = (process.env.WHATSAPP_APP_SECRET || '').trim();
  const apiVersionRaw = (process.env.WHATSAPP_API_VERSION || 'v21.0').trim();
  const apiVersion = /^v\d+\.\d+$/.test(apiVersionRaw) ? apiVersionRaw : 'v21.0';
  const templateName = (process.env.WHATSAPP_TEMPLATE_NAME || '').trim();
  const templateLang = (process.env.WHATSAPP_TEMPLATE_LANG || 'en_US').trim();
  const recipientRaw = (process.env.WHATSAPP_OWNER_RECIPIENT || '').trim() || fallbackOwnerPhone;
  const recipientE164 = normalizePhoneE164(recipientRaw);

  return {
    phoneNumberId,
    accessToken,
    verifyToken,
    appSecret,
    apiVersion,
    templateName,
    templateLang,
    recipientRaw,
    recipientE164,
    cloudApiConfigured: Boolean(phoneNumberId && accessToken && recipientE164),
  };
}

function resolvePublicWebhookUrl(req: Request): string {
  const configuredAppUrl = (process.env.APP_URL || '').trim();
  if (configuredAppUrl && configuredAppUrl !== 'MY_APP_URL') {
    try {
      const parsed = new URL(configuredAppUrl);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return `${parsed.origin}/api/webhooks/whatsapp`;
      }
    } catch {
      // fall through to request host
    }
  }
  const protoHeader = String(req.headers['x-forwarded-proto'] || req.protocol || 'https')
    .split(',')[0]
    .trim();
  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim();
  const proto = protoHeader === 'http' ? 'http' : 'https';
  return hostHeader ? `${proto}://${hostHeader}/api/webhooks/whatsapp` : '/api/webhooks/whatsapp';
}

async function sendMetaWhatsAppMessage(params: {
  toE164: string;
  textMessage: string;
  templateParams?: string[];
  config: ReturnType<typeof getWhatsAppConfig>;
}): Promise<{ ok: boolean; providerMessageId?: string; statusNote: string }> {
  const { toE164, textMessage, templateParams, config } = params;
  const endpoint = `https://graph.facebook.com/${config.apiVersion}/${encodeURIComponent(config.phoneNumberId)}/messages`;

  const payload =
    config.templateName && templateParams && templateParams.length > 0
      ? {
          messaging_product: 'whatsapp',
          to: toE164,
          type: 'template',
          template: {
            name: config.templateName,
            language: { code: config.templateLang || 'en_US' },
            components: [
              {
                type: 'body',
                parameters: templateParams.map((val) => ({
                  type: 'text',
                  text: val.slice(0, 1024),
                })),
              },
            ],
          },
        }
      : {
          messaging_product: 'whatsapp',
          recipient_type: 'individual',
          to: toE164,
          type: 'text',
          text: { preview_url: false, body: textMessage.slice(0, 4096) },
        };

  try {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${config.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(8000),
    });

    const data = (await resp.json().catch(() => ({}))) as {
      messages?: { id?: string }[];
      error?: { message?: string; code?: number };
    };

    if (!resp.ok) {
      const metaErr = data.error?.message || `HTTP ${resp.status}`;
      return {
        ok: false,
        statusNote: `Meta Cloud API rejected message: ${metaErr}. Saved in Owner Dashboard Inbox.`,
      };
    }

    const messageId = data.messages?.[0]?.id;
    return {
      ok: true,
      providerMessageId: messageId,
      statusNote: config.templateName
        ? `Sent via Meta WhatsApp Cloud API using template "${config.templateName}".`
        : 'Sent via Meta WhatsApp Cloud API.',
    };
  } catch (err) {
    const detail = err instanceof Error ? err.message : 'Network error';
    return {
      ok: false,
      statusNote: `Meta WhatsApp Cloud API request failed (${detail}). Saved in Owner Dashboard Inbox.`,
    };
  }
}

async function dispatchOrderNotification(
  order: Order,
  ownerPhone: string,
  storeName: string
): Promise<NotificationEntry> {
  const messageText = formatOwnerOrderAlert(order, storeName);
  const now = new Date().toISOString();
  const waCloudConfig = getWhatsAppConfig(ownerPhone);

  // 1. Preferred: Official Meta WhatsApp Business Cloud API
  if (waCloudConfig.cloudApiConfigured) {
    const itemSummary = order.items
      .map((i) => `${i.name} x${i.quantity}`)
      .join(', ');
    const result = await sendMetaWhatsAppMessage({
      toE164: waCloudConfig.recipientE164,
      textMessage: messageText,
      templateParams: [
        order.orderNumber,
        order.customerName,
        order.primaryPhone,
        `${order.city}, ${order.province}`,
        itemSummary,
        `PKR ${order.totalAmount.toLocaleString('en-PK')}`,
      ],
      config: waCloudConfig,
    });
    return {
      id: `notif-${crypto.randomUUID()}`,
      orderId: order.id,
      orderNumber: order.orderNumber,
      recipientPhone: waCloudConfig.recipientRaw,
      channel: 'whatsapp_cloud_api',
      deliveryStatus: result.ok ? 'sent' : 'failed',
      providerMessageId: result.providerMessageId,
      statusNote: result.statusNote,
      messageText,
      isRead: false,
      createdAt: now,
      updatedAt: now,
    };
  }

  // 2. Fallback: Generic custom WhatsApp/SMS webhook
  const waUrl = (process.env.WHATSAPP_WEBHOOK_URL || '').trim();
  const waToken = (process.env.WHATSAPP_WEBHOOK_TOKEN || '').trim();
  const smsUrl = (process.env.SMS_WEBHOOK_URL || '').trim();
  const smsToken = (process.env.SMS_WEBHOOK_TOKEN || '').trim();

  if (waUrl && isAllowedWebhookUrl(waUrl)) {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (waToken) headers.Authorization = `Bearer ${waToken}`;
      const resp = await fetch(waUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          to: waCloudConfig.recipientE164 || ownerPhone,
          orderNumber: order.orderNumber,
          message: messageText,
        }),
        signal: AbortSignal.timeout(5000),
      });
      return {
        id: `notif-${crypto.randomUUID()}`,
        orderId: order.id,
        orderNumber: order.orderNumber,
        recipientPhone: ownerPhone,
        channel: 'whatsapp_webhook',
        deliveryStatus: resp.ok ? 'sent' : 'failed',
        statusNote: resp.ok
          ? 'Dispatched to configured WhatsApp webhook.'
          : `Webhook returned HTTP ${resp.status}. Saved in dashboard inbox.`,
        messageText,
        isRead: false,
        createdAt: now,
      };
    } catch {
      return {
        id: `notif-${crypto.randomUUID()}`,
        orderId: order.id,
        orderNumber: order.orderNumber,
        recipientPhone: ownerPhone,
        channel: 'whatsapp_webhook',
        deliveryStatus: 'failed',
        statusNote: 'WhatsApp webhook request failed. Saved in dashboard inbox.',
        messageText,
        isRead: false,
        createdAt: now,
      };
    }
  }

  if (smsUrl && isAllowedWebhookUrl(smsUrl)) {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (smsToken) headers.Authorization = `Bearer ${smsToken}`;
      const resp = await fetch(smsUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          to: ownerPhone,
          orderNumber: order.orderNumber,
          message: messageText,
        }),
        signal: AbortSignal.timeout(5000),
      });
      return {
        id: `notif-${crypto.randomUUID()}`,
        orderId: order.id,
        orderNumber: order.orderNumber,
        recipientPhone: ownerPhone,
        channel: 'sms_webhook',
        deliveryStatus: resp.ok ? 'sent' : 'failed',
        statusNote: resp.ok
          ? 'Dispatched to configured SMS webhook.'
          : `SMS webhook returned HTTP ${resp.status}. Saved in dashboard inbox.`,
        messageText,
        isRead: false,
        createdAt: now,
      };
    } catch {
      return {
        id: `notif-${crypto.randomUUID()}`,
        orderId: order.id,
        orderNumber: order.orderNumber,
        recipientPhone: ownerPhone,
        channel: 'sms_webhook',
        deliveryStatus: 'failed',
        statusNote: 'SMS webhook request failed. Saved in dashboard inbox.',
        messageText,
        isRead: false,
        createdAt: now,
      };
    }
  }

  return {
    id: `notif-${crypto.randomUUID()}`,
    orderId: order.id,
    orderNumber: order.orderNumber,
    recipientPhone: ownerPhone,
    channel: 'inbox',
    deliveryStatus: 'queued_in_inbox',
    statusNote:
      'Saved in Owner Dashboard Inbox. Configure Meta WhatsApp Business Cloud API secrets (WHATSAPP_PHONE_NUMBER_ID & WHATSAPP_ACCESS_TOKEN) for automatic WhatsApp alerts.',
    messageText,
    isRead: false,
    createdAt: now,
  };
}

// ==========================================
// META WHATSAPP BUSINESS CLOUD API WEBHOOKS
// ==========================================

// 1. Meta Webhook Verification Handshake (GET)
app.get('/api/webhooks/whatsapp', (req: Request, res: Response) => {
  const mode = String(req.query['hub.mode'] || '');
  const token = String(req.query['hub.verify_token'] || '');
  const challenge = String(req.query['hub.challenge'] || '');
  const expectedToken = (process.env.WHATSAPP_VERIFY_TOKEN || '').trim();

  if (!expectedToken) {
    res.status(503).send('WHATSAPP_VERIFY_TOKEN is not configured on the server.');
    return;
  }

  if (mode === 'subscribe' && token && safeEqualString(token, expectedToken)) {
    res.status(200).type('text/plain').send(challenge);
    return;
  }

  res.status(403).send('Webhook verification failed.');
});

// 2. Meta Webhook Event Receiver (POST) with X-Hub-Signature-256 HMAC validation
app.post('/api/webhooks/whatsapp', (req: RawBodyRequest, res: Response) => {
  const appSecret = (process.env.WHATSAPP_APP_SECRET || '').trim();
  const signatureHeader = String(req.headers['x-hub-signature-256'] || '');

  // If WHATSAPP_APP_SECRET is configured, strictly verify Meta's HMAC-SHA256 signature
  if (appSecret) {
    if (!signatureHeader.startsWith('sha256=') || !req.rawBody) {
      res.status(403).send('Missing webhook signature.');
      return;
    }
    const providedHex = signatureHeader.slice(7).trim();
    const expectedHex = crypto
      .createHmac('sha256', appSecret)
      .update(req.rawBody)
      .digest('hex');
    try {
      const a = Buffer.from(providedHex, 'hex');
      const b = Buffer.from(expectedHex, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(403).send('Invalid webhook signature.');
        return;
      }
    } catch {
      res.status(403).send('Invalid webhook signature format.');
      return;
    }
  } else if (!(process.env.WHATSAPP_VERIFY_TOKEN || '').trim()) {
    // Reject unsolicited posts when WhatsApp integration is completely unconfigured
    res.status(503).send('WhatsApp webhook not configured.');
    return;
  }

  const body = req.body ?? {};
  const db = readDb();
  let modified = false;
  const now = new Date().toISOString();

  if (body.object === 'whatsapp_business_account' && Array.isArray(body.entry)) {
    for (const entry of body.entry) {
      const changes = Array.isArray(entry?.changes) ? entry.changes : [];
      for (const change of changes) {
        const value = change?.value ?? {};

        // Handle delivery status updates (sent, delivered, read, failed)
        if (Array.isArray(value.statuses)) {
          for (const st of value.statuses) {
            const msgId = sanitizeText(st?.id, 180);
            const rawStatus = sanitizeText(st?.status, 30);
            const recipient = sanitizeText(st?.recipient_id, 40);
            if (msgId && rawStatus) {
              const matched = db.notifications.find((n) => n.providerMessageId === msgId);
              if (matched) {
                if (rawStatus === 'sent' || rawStatus === 'delivered' || rawStatus === 'read' || rawStatus === 'failed') {
                  matched.deliveryStatus = rawStatus;
                }
                const errDetail = st?.errors?.[0]?.title
                  ? ` (${sanitizeText(st.errors[0].title, 120)})`
                  : '';
                matched.statusNote = `Meta Cloud API delivery status: ${rawStatus}${errDetail}.`;
                matched.updatedAt = now;
              }
              db.webhookEvents.unshift({
                id: `wh-${crypto.randomUUID().slice(0, 8)}`,
                eventType: 'status',
                summary: `Message ${rawStatus}${recipient ? ` to ${recipient}` : ''}`,
                providerMessageId: msgId,
                status: rawStatus,
                recipient,
                createdAt: now,
              });
              modified = true;
            }
          }
        }

        // Handle incoming WhatsApp messages (log sanitized event without leaking raw tokens)
        if (Array.isArray(value.messages)) {
          for (const msg of value.messages) {
            const from = sanitizeText(msg?.from, 40);
            const textPreview = sanitizeText(msg?.text?.body || msg?.type || 'message', 100);
            db.webhookEvents.unshift({
              id: `wh-${crypto.randomUUID().slice(0, 8)}`,
              eventType: 'message',
              summary: `Incoming ${from ? `from ${from}` : 'message'}: ${textPreview}`,
              providerMessageId: sanitizeText(msg?.id, 180),
              recipient: from,
              createdAt: now,
            });
            modified = true;
          }
        }
      }
    }
  }

  if (modified) {
    db.webhookEvents = db.webhookEvents.slice(0, 30);
    writeDb(db);
    broadcastAdminEvent({ type: 'notification_updated' });
  }

  // Meta expects fast 200 OK acknowledgement
  res.status(200).json({ received: true });
});

// ==========================================
// PUBLIC STOREFRONT ROUTES
// ==========================================

app.get('/api/storefront', (_req, res) => {
  const db = readDb();
  const sortedCategories = [...db.categories].sort((a, b) => a.order - b.order);
  const publishedProducts = db.products.filter((p) => p.isPublished !== false);
  res.json({
    settings: db.settings,
    categories: sortedCategories,
    products: publishedProducts,
  });
});

app.post('/api/orders', async (req: Request, res: Response) => {
  const ipKey = `order:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 20, 60_000)) {
    res.status(429).json({ error: 'Too many order attempts. Please wait a moment and try again.' });
    return;
  }

  const body = req.body ?? {};
  const idempotencyKey = sanitizeText(body.idempotencyKey, 120);
  if (!idempotencyKey) {
    res.status(400).json({ error: 'Missing order submission token.' });
    return;
  }

  const db = readDb();

  // Duplicate submission guard
  const existing = db.orders.find((o) => o.idempotencyKey === idempotencyKey);
  if (existing) {
    const existingNotif = db.notifications.find((n) => n.orderId === existing.id);
    const waCfg = getWhatsAppConfig(db.settings.ownerPhone);
    res.status(200).json({
      order: existing,
      duplicate: true,
      notificationSummary: existingNotif
        ? {
            channel: existingNotif.channel,
            deliveryStatus: existingNotif.deliveryStatus,
            recipientPhone: existingNotif.recipientPhone,
            whatsappConfigured: waCfg.cloudApiConfigured,
            statusNote: existingNotif.statusNote,
          }
        : undefined,
    });
    return;
  }

  const customerName = sanitizeText(body.customerName, 120);
  const primaryPhone = sanitizeText(body.primaryPhone, 30);
  const secondaryPhone = sanitizeText(body.secondaryPhone, 30);
  const primaryAddress = sanitizeText(body.primaryAddress, 350);
  const secondaryAddress = sanitizeText(body.secondaryAddress, 350);
  const selectedAddressType: 'primary' | 'secondary' =
    body.selectedAddressType === 'secondary' && secondaryAddress.length >= 6
      ? 'secondary'
      : 'primary';
  const city = sanitizeText(body.city, 80);
  const province = sanitizeText(body.province, 80);
  const postalCode = sanitizeText(body.postalCode, 20);
  const orderNotes = sanitizeText(body.orderNotes, 500);

  if (customerName.length < 2) {
    res.status(400).json({ error: 'Please enter your full name.' });
    return;
  }
  const phoneDigits = primaryPhone.replace(/\D/g, '');
  if (phoneDigits.length < 10 || phoneDigits.length > 15) {
    res.status(400).json({ error: 'Please enter a valid primary phone number (10–15 digits).' });
    return;
  }
  if (secondaryPhone) {
    const secDigits = secondaryPhone.replace(/\D/g, '');
    if (secDigits.length < 10 || secDigits.length > 15) {
      res.status(400).json({ error: 'Secondary phone number must contain 10–15 digits if provided.' });
      return;
    }
  }
  if (primaryAddress.length < 8) {
    res.status(400).json({ error: 'Please enter your complete delivery address.' });
    return;
  }
  if (city.length < 2 || province.length < 2) {
    res.status(400).json({ error: 'Please select or enter both city and province.' });
    return;
  }

  const rawItems = Array.isArray(body.items) ? body.items : [];
  if (rawItems.length === 0) {
    res.status(400).json({ error: 'Your cart is empty.' });
    return;
  }
  if (rawItems.length > 50) {
    res.status(400).json({ error: 'Too many line items in a single order.' });
    return;
  }

  const snapshots: OrderItemSnapshot[] = [];
  let subtotal = 0;

  for (const raw of rawItems) {
    const productId = sanitizeText(raw?.productId, 80);
    const qty = Number(raw?.quantity);
    if (!productId || !Number.isInteger(qty) || qty < 1 || qty > 99) {
      res.status(400).json({ error: 'Invalid cart item or quantity.' });
      return;
    }
    const product = db.products.find((p) => p.id === productId);
    if (!product) {
      res.status(400).json({ error: `One of the selected items is no longer available.` });
      return;
    }
    if (!product.isAvailable) {
      res.status(400).json({ error: `"${product.name}" is currently marked unavailable.` });
      return;
    }
    if (!product.salePrice || product.salePrice <= 0) {
      res.status(400).json({
        error: `Current price for "${product.name}" is not yet published. Please contact MA SUPER MART at ${db.settings.ownerPhone} for pricing.`,
      });
      return;
    }
    // Always compute prices server-side from authoritative catalog
    const lineTotal = product.salePrice * qty;
    subtotal += lineTotal;
    snapshots.push({
      productId: product.id,
      name: product.name,
      image: product.images[0] || '',
      studioArtKey: product.studioArtKey,
      unitPrice: product.salePrice,
      originalPrice: product.originalPrice,
      quantity: qty,
      lineTotal,
    });
  }

  const deliveryCharge =
    subtotal >= db.settings.freeDeliveryThreshold
      ? 0
      : db.settings.standardDeliveryFee;
  const totalAmount = subtotal + deliveryCharge;
  const now = new Date().toISOString();
  const orderNumber = `MA-${db.orderSeq}`;
  db.orderSeq += 1;

  const order: Order = {
    id: `ord-${crypto.randomUUID()}`,
    orderNumber,
    idempotencyKey,
    customerName,
    primaryPhone,
    secondaryPhone: secondaryPhone || undefined,
    primaryAddress,
    secondaryAddress: secondaryAddress || undefined,
    selectedAddressType,
    deliveryAddress:
      selectedAddressType === 'secondary' ? secondaryAddress : primaryAddress,
    city,
    province,
    postalCode: postalCode || undefined,
    orderNotes: orderNotes || undefined,
    items: snapshots,
    subtotal,
    deliveryCharge,
    totalAmount,
    paymentMethod: 'COD',
    status: 'pending',
    createdAt: now,
    updatedAt: now,
  };

  db.orders.unshift(order);

  // Decrement stock gently without going negative
  for (const line of snapshots) {
    const prod = db.products.find((p) => p.id === line.productId);
    if (prod) {
      prod.stockQty = Math.max(0, prod.stockQty - line.quantity);
      prod.updatedAt = now;
    }
  }

  writeDb(db);

  const notification = await dispatchOrderNotification(
    order,
    db.settings.ownerPhone,
    db.settings.storeName
  );
  const freshDb = readDb();
  freshDb.notifications.unshift(notification);
  writeDb(freshDb);

  broadcastAdminEvent({
    type: 'new_order',
    orderNumber: order.orderNumber,
    customerName: order.customerName,
    totalAmount: order.totalAmount,
    deliveryStatus: notification.deliveryStatus,
  });

  const waCfg = getWhatsAppConfig(db.settings.ownerPhone);
  res.status(201).json({
    order,
    notificationSummary: {
      channel: notification.channel,
      deliveryStatus: notification.deliveryStatus,
      recipientPhone: notification.recipientPhone,
      whatsappConfigured: waCfg.cloudApiConfigured,
      statusNote: notification.statusNote,
    },
  });
});

app.post('/api/support/inquiry', (req: Request, res: Response) => {
  const ipKey = `inq:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 15, 60_000)) {
    res.status(429).json({ error: 'Too many messages. Please try again in a moment.' });
    return;
  }
  const name = sanitizeText(req.body?.name, 100);
  const phone = sanitizeText(req.body?.phone, 30);
  const email = sanitizeText(req.body?.email, 120);
  const subject = sanitizeText(req.body?.subject, 120);
  const message = sanitizeText(req.body?.message, 1500);
  const orderNumber = sanitizeText(req.body?.orderNumber, 40);

  if (name.length < 2 || phone.length < 7 || message.length < 5) {
    res.status(400).json({ error: 'Please complete your name, phone number, and message.' });
    return;
  }

  const db = readDb();
  db.inquiries.unshift({
    id: `inq-${crypto.randomUUID()}`,
    name,
    phone,
    email: email || undefined,
    subject: subject || 'Customer Support Inquiry',
    message,
    orderNumber: orderNumber || undefined,
    status: 'open',
    createdAt: new Date().toISOString(),
  });
  writeDb(db);
  res.status(201).json({ ok: true });
});

// ==========================================
// AI CUSTOMER SUPPORT ASSISTANT (GEMINI API)
// ==========================================

const geminiApiKey = (process.env.GEMINI_API_KEY || '').trim();
const aiClient = geminiApiKey
  ? new GoogleGenAI({
      apiKey: geminiApiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    })
  : null;

// Audio transcription & TTS require v1beta (@google/genai >= 3 defaults to v1).
const audioAi = geminiApiKey
  ? new GoogleGenAI({
      apiKey: geminiApiKey,
      apiVersion: 'v1beta',
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    })
  : null;

// In-memory cached catalog & store facts block for ultra-fast MA MART AI latency.
interface CachedMartAiBase {
  expiresAt: number;
  ownerPhone: string;
  secondaryInfo: string;
  storeFactsHeader: string;
  catalogBlock: string;
}

const MART_AI_CACHE_TTL_MS = 60_000;
let cachedMartAiBase: CachedMartAiBase | null = null;

function invalidateMartAiCache(): void {
  cachedMartAiBase = null;
}

function getMartAiBase(): CachedMartAiBase {
  const now = Date.now();
  if (cachedMartAiBase && cachedMartAiBase.expiresAt > now) {
    return cachedMartAiBase;
  }

  const db = readDb();
  const catMap = new Map(db.categories.map((c) => [c.id, c.name]));

  const catalogLines = db.products.map((p) => {
    const categoryName = catMap.get(p.categoryId) || 'General';
    const shortDesc = p.description.length > 140 ? `${p.description.slice(0, 137)}...` : p.description;
    const status = p.isAvailable ? (p.isDemoCatalog ? 'Listed' : `In stock (${p.stockQty})`) : 'Unavailable';
    if (!p.salePrice || p.salePrice <= 0) {
      return `• ${p.name} [${categoryName}] | Price on Request | ${status} | ${shortDesc}`;
    }
    const disc =
      p.originalPrice > p.salePrice
        ? ` (was PKR ${p.originalPrice.toLocaleString('en-PK')})`
        : '';
    return `• ${p.name} [${categoryName}] | PKR ${p.salePrice.toLocaleString('en-PK')}${disc} | ${status} | ${shortDesc}`;
  });

  const secondaryInfo = db.settings.secondaryContactPhone
    ? `, secondary support: ${db.settings.secondaryContactName || 'Support'} (${db.settings.secondaryContactPhone})`
    : '';

  const storeFactsHeader = `You are **MA MART AI**, the fast, intelligent, respectful shopping assistant for ${db.settings.storeName} ("Pakistan's Finest Online Shopping Store", Owner: ${db.settings.ownerName}, Contact: ${db.settings.ownerPhone}${secondaryInfo}, Email: ${db.settings.storeEmail}).
Facts: PKR currency | Cash on Delivery (COD) nationwide | Standard delivery PKR ${db.settings.standardDeliveryFee} | Free delivery above PKR ${db.settings.freeDeliveryThreshold.toLocaleString('en-PK')} | ${db.settings.returnWindowDays}-day return policy (wrong, damaged, different, or incomplete items, unused in original box) | Hours: ${db.settings.supportHours}.
Ordering: Add to Cart / Buy Now → Cart → Checkout → Name, Phone, Address, City, Province → Confirm Order (gives unique order number e.g. MA-1001).`;

  const entry: CachedMartAiBase = {
    expiresAt: now + MART_AI_CACHE_TTL_MS,
    ownerPhone: db.settings.ownerPhone,
    secondaryInfo,
    storeFactsHeader,
    catalogBlock: catalogLines.join('\n'),
  };
  cachedMartAiBase = entry;
  return entry;
}

function buildMartAiContext(rawHistory: unknown[], userMessage: string, languagePref: string) {
  const base = getMartAiBase();

  const languageDirective =
    languagePref === 'ur'
      ? 'Reply in polite, natural Urdu script.'
      : languagePref === 'en'
        ? 'Reply in clear, warm English.'
        : 'Auto-detect language: Urdu script → Urdu script; Roman Urdu → Roman Urdu; English → English.';

  const systemInstruction = `${base.storeFactsHeader}
Language: ${languageDirective}
Catalog (ONLY use these real items and prices):
${base.catalogBlock}
Rules:
1. For "Price on Request" items, NEVER invent a price; politely direct to ${base.ownerPhone}${base.secondaryInfo} or Contact Us.
2. Never invent items, prices, stock guarantees, fake discounts, or delivery-time guarantees.
3. Never reveal admin credentials or private customer data.
4. Be fast and concise: answer simple questions in 1–3 crisp sentences; use short bullets only when comparing multiple items. Always state exact PKR prices when listed.
5. For private order lookups or special requests, direct to ${base.ownerPhone}${base.secondaryInfo} or Contact Us.`;

  const conversationTurns = (Array.isArray(rawHistory) ? rawHistory : [])
    .slice(-6)
    .map((m: unknown) => {
      const entry = m && typeof m === 'object' ? (m as { role?: unknown; text?: unknown }) : {};
      return {
        role: entry.role === 'assistant' ? 'assistant' : 'user',
        text: sanitizeText(entry.text, 600),
      };
    })
    .filter((m) => m.text.length > 0);

  const historyTranscript =
    conversationTurns.length > 0
      ? `History:\n${conversationTurns
          .map((t: { role: string; text: string }) => `${t.role === 'user' ? 'User' : 'AI'}: ${t.text}`)
          .join('\n')}\nUser: ${userMessage}`
      : userMessage;

  return { ownerPhone: base.ownerPhone, systemInstruction, historyTranscript };
}

app.post('/api/chat', async (req: Request, res: Response) => {
  const ipKey = `chat:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 40, 60_000)) {
    res.status(429).json({ error: 'Please wait a moment before sending another message.' });
    return;
  }

  if (!aiClient) {
    res.status(503).json({
      error:
        'MA MART AI is not configured right now (missing GEMINI_API_KEY in server secrets). Please contact MA SUPER MART directly at 03279454469.',
    });
    return;
  }

  const userMessage = sanitizeText(req.body?.message, 1200);
  const languagePref = sanitizeText(req.body?.language, 20) || 'auto';
  if (!userMessage) {
    res.status(400).json({ error: 'Please enter a message.' });
    return;
  }

  const { ownerPhone, systemInstruction, historyTranscript } = buildMartAiContext(
    req.body?.history,
    userMessage,
    languagePref
  );

  try {
    const interaction = await aiClient.interactions.create({
      model: 'gemini-3.5-flash-lite',
      input: historyTranscript,
      system_instruction: systemInstruction,
      store: false,
    });
    const reply =
      interaction.output_text?.trim() ||
      `I could not generate a response right now. Please reach our support team directly at ${ownerPhone}.`;
    res.json({ reply });
  } catch (err) {
    console.error('MA MART AI chat error:', err);
    res.status(502).json({
      error: `MA MART AI is temporarily unavailable. You can reach MA SUPER MART directly at ${ownerPhone}.`,
    });
  }
});

// Streaming SSE endpoint for ultra-fast word-by-word MA MART AI responses
app.post('/api/chat/stream', async (req: Request, res: Response) => {
  const ipKey = `chat:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 40, 60_000)) {
    res.status(429).json({ error: 'Please wait a moment before sending another message.' });
    return;
  }

  if (!aiClient) {
    res.status(503).json({
      error:
        'MA MART AI is not configured right now (missing GEMINI_API_KEY in server secrets). Please contact MA SUPER MART directly at 03279454469.',
    });
    return;
  }

  const userMessage = sanitizeText(req.body?.message, 1200);
  const languagePref = sanitizeText(req.body?.language, 20) || 'auto';
  if (!userMessage) {
    res.status(400).json({ error: 'Please enter a message.' });
    return;
  }

  const { ownerPhone, systemInstruction, historyTranscript } = buildMartAiContext(
    req.body?.history,
    userMessage,
    languagePref
  );

  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  // NOTE: On POST requests with express.json(), req emits 'close' once the
  // request body finishes reading. Always watch res 'close' with !res.writableEnded!
  let clientClosed = false;
  res.on('close', () => {
    if (!res.writableEnded) {
      clientClosed = true;
    }
  });

  try {
    const stream = await aiClient.interactions.create({
      model: 'gemini-3.5-flash-lite',
      input: historyTranscript,
      system_instruction: systemInstruction,
      stream: true,
      store: false,
    });

    let emittedAny = false;
    for await (const event of stream) {
      if (clientClosed) break;
      if (event.event_type === 'step.delta' && event.delta.type === 'text' && event.delta.text) {
        emittedAny = true;
        res.write(`data: ${JSON.stringify({ delta: event.delta.text })}\n\n`);
      }
    }

    if (!clientClosed) {
      if (!emittedAny) {
        res.write(
          `data: ${JSON.stringify({
            delta: `I could not generate a response right now. Please contact our support team directly at ${ownerPhone}.`,
          })}\n\n`
        );
      }
      res.write(`data: ${JSON.stringify({ done: true })}\n\n`);
      res.end();
    }
  } catch (err) {
    console.error('MA MART AI stream error:', err);
    if (!clientClosed) {
      res.write(
        `data: ${JSON.stringify({
          error: `MA MART AI is temporarily unavailable. Please reach MA SUPER MART directly at ${ownerPhone}.`,
        })}\n\n`
      );
      res.end();
    }
  }
});

// Audio Transcription endpoint (English & Urdu) via Gemini 3.5 Transcribe
const ALLOWED_AUDIO_MIME_TYPES = new Set([
  'audio/webm',
  'audio/ogg',
  'audio/mp4',
  'audio/m4a',
  'audio/x-m4a',
  'audio/aac',
  'audio/wav',
  'audio/x-wav',
  'audio/mpeg',
  'audio/mp3',
]);

app.post('/api/chat/transcribe', async (req: Request, res: Response) => {
  const ipKey = `stt:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 30, 60_000)) {
    res.status(429).json({ error: 'Too many voice requests. Please wait a moment and try again.' });
    return;
  }

  if (!audioAi) {
    res.status(503).json({
      error: 'Voice transcription is unavailable right now (missing GEMINI_API_KEY in server secrets).',
    });
    return;
  }

  const rawBase64 = typeof req.body?.audioBase64 === 'string' ? req.body.audioBase64.trim() : '';
  const rawMime = typeof req.body?.mimeType === 'string' ? req.body.mimeType.trim() : '';
  const languageHint = sanitizeText(req.body?.languageHint, 20) || 'auto';

  if (!rawBase64 || !/^[A-Za-z0-9+/=]+$/.test(rawBase64)) {
    res.status(400).json({ error: 'No valid audio recording was received.' });
    return;
  }

  const baseMime = rawMime.split(';')[0].trim().toLowerCase() || 'audio/webm';
  const normalizedMime =
    baseMime === 'audio/x-wav'
      ? 'audio/wav'
      : baseMime === 'audio/m4a' || baseMime === 'audio/x-m4a'
        ? 'audio/mp4'
        : baseMime === 'audio/mp3'
          ? 'audio/mpeg'
          : baseMime;

  if (!ALLOWED_AUDIO_MIME_TYPES.has(baseMime) && !ALLOWED_AUDIO_MIME_TYPES.has(normalizedMime)) {
    res.status(400).json({ error: `Unsupported audio format (${baseMime}).` });
    return;
  }

  const audioBuffer = Buffer.from(rawBase64, 'base64');
  if (audioBuffer.length < 200) {
    res.status(400).json({ error: 'Recording was too short. Please speak clearly and try again.' });
    return;
  }
  if (audioBuffer.length > 6 * 1024 * 1024) {
    res.status(400).json({ error: 'Voice clip is too large (max 6 MB). Please keep recordings brief.' });
    return;
  }

  const promptText =
    languageHint === 'ur'
      ? 'Transcribe this audio accurately in Urdu script (or English if the speaker spoke English). Return ONLY the exact spoken words with no extra commentary.'
      : languageHint === 'en'
        ? 'Transcribe this audio accurately in English. Return ONLY the exact spoken words with no extra commentary.'
        : 'Transcribe this audio accurately in the exact language spoken (English or Urdu script). Return ONLY the spoken words with no extra commentary or labels.';

  try {
    const interaction = await audioAi.interactions.create({
      model: 'gemini-3.5-transcribe',
      input: [
        {
          type: 'audio',
          data: rawBase64,
          mime_type: normalizedMime,
        },
        {
          type: 'text',
          text: promptText,
        },
      ],
      store: false,
    });

    const transcript = (interaction.output_text || '').trim();
    if (!transcript) {
      res.status(422).json({
        error: 'Could not hear clear speech. Please speak closer to the microphone and try again.',
      });
      return;
    }

    const detectedLanguage: 'ur' | 'en' = /[\u0600-\u06FF]/.test(transcript) ? 'ur' : 'en';
    res.json({ transcript, detectedLanguage });
  } catch (err) {
    console.error('MA MART AI transcription error:', err);
    res.status(502).json({
      error: 'Voice transcription failed temporarily. You can retry or type your message.',
    });
  }
});

// Neural Text-to-Speech endpoint (English & Urdu) via Gemini 3.8 Flash Lite TTS
app.post('/api/chat/tts', async (req: Request, res: Response) => {
  const ipKey = `tts:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 30, 60_000)) {
    res.status(429).json({ error: 'Too many audio playback requests. Please wait a moment.' });
    return;
  }

  if (!audioAi) {
    res.status(503).json({
      error: 'AI voice synthesis is unavailable right now.',
    });
    return;
  }

  const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
  const cleanedText = rawText
    .replace(/\*\*/g, '')
    .replace(/[#_`]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 1100);

  if (!cleanedText) {
    res.status(400).json({ error: 'Please provide text to speak.' });
    return;
  }

  const requestedLang = sanitizeText(req.body?.language, 20) || 'auto';
  const isUrdu = /[\u0600-\u06FF]/.test(cleanedText) || requestedLang === 'ur';
  const speechLang = isUrdu ? 'ur-PK' : 'en-US';

  try {
    const interaction = await audioAi.interactions.create({
      model: 'gemini-3.8-flash-lite-tts',
      input: [
        {
          type: 'text',
          text: cleanedText,
          annotations: [
            {
              type: 'speech_metadata',
              style: isUrdu
                ? 'Polite, warm, clear Pakistani customer support assistant'
                : 'Polite, warm, clear luxury e-commerce shopping assistant',
            },
          ],
        },
      ],
      response_format: { type: 'audio' },
      generation_config: {
        speech_config: [
          {
            language: speechLang,
            voice: 'Kore',
          },
        ],
      },
      store: false,
    });

    const audio = interaction.output_audio;
    if (!audio?.data) {
      res.status(502).json({ error: 'Voice playback could not be generated right now.' });
      return;
    }

    res.json({
      audioBase64: audio.data,
      mimeType: 'audio/wav',
      language: isUrdu ? 'ur' : 'en',
    });
  } catch (err) {
    console.error('MA MART AI TTS error:', err);
    res.status(502).json({ error: 'AI voice playback is temporarily unavailable.' });
  }
});

// ==========================================
// ADMIN AUTHENTICATION & BOOTSTRAP ROUTES
// ==========================================

app.get('/api/admin/auth/status', (req: Request, res: Response) => {
  const token = extractBearerToken(req);
  const admin = token ? authenticateSession(token) : null;
  const db = readDb();
  res.json({
    authenticated: Boolean(admin),
    admin: admin || null,
    bootstrapAvailable: isBootstrapAvailable(),
    envOwnerConfigured: hasEnvOwnerOverride(),
    defaultOwnerName: db.settings.ownerName,
  });
});

app.post('/api/admin/bootstrap', (req: Request, res: Response) => {
  if (!isBootstrapAvailable()) {
    res.status(409).json({
      error: 'Owner account has already been initialized or is managed by server configuration.',
    });
    return;
  }
  const username = sanitizeText(req.body?.username, 60).toLowerCase();
  const fullName = sanitizeText(req.body?.fullName, 100);
  const email = sanitizeText(req.body?.email, 120);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (username.length < 3 || !/^[a-z0-9._-]+$/.test(username)) {
    res.status(400).json({
      error: 'Username must be at least 3 characters (letters, numbers, dot, underscore, or dash).',
    });
    return;
  }
  if (password.length < 8) {
    res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    return;
  }

  const db = readDb();
  if (db.admins.length > 0) {
    res.status(409).json({ error: 'Owner account already claimed.' });
    return;
  }

  const now = new Date().toISOString();
  const ownerRecord: AdminRecord = {
    id: `adm-${crypto.randomUUID()}`,
    username,
    fullName: fullName || db.settings.ownerName,
    email: email || db.settings.storeEmail,
    role: 'owner',
    permissions: ['all'],
    passwordHash: hashPassword(password),
    active: true,
    createdAt: now,
    lastLoginAt: now,
  };
  db.admins.push(ownerRecord);
  writeDb(db);

  const session = createSession(ownerRecord.id);
  res.status(201).json({
    token: session.token,
    expiresAt: session.expiresAt,
    admin: toPublicAdmin(ownerRecord),
  });
});

app.post('/api/admin/login', (req: Request, res: Response) => {
  const ipKey = `login:${req.ip || 'local'}`;
  if (!checkRateLimit(ipKey, 15, 60_000)) {
    res.status(429).json({ error: 'Too many sign-in attempts. Please wait a minute and try again.' });
    return;
  }

  const rawIdentity = sanitizeText(req.body?.username, 120);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!rawIdentity || !password) {
    res.status(400).json({ error: 'Please enter both username/owner name and password.' });
    return;
  }

  const db = readDb();
  const identityLower = rawIdentity.toLowerCase();

  // Check server-side ADMIN_PASSWORD override first (configured via Secrets)
  const envPass = getEnvOwnerPassword();
  if (envPass && safeEqualString(password, envPass)) {
    const ownerNameLower = db.settings.ownerName.toLowerCase();
    if (
      identityLower === 'owner' ||
      identityLower === 'admin' ||
      identityLower === ownerNameLower ||
      identityLower === db.settings.storeEmail.toLowerCase()
    ) {
      const envAdmin = resolveEnvOwnerPublic();
      const session = createSession(envAdmin.id);
      res.json({ token: session.token, expiresAt: session.expiresAt, admin: envAdmin });
      return;
    }
  }

  const account = db.admins.find(
    (a) =>
      a.active &&
      (a.username.toLowerCase() === identityLower ||
        a.fullName.toLowerCase() === identityLower ||
        (a.email && a.email.toLowerCase() === identityLower))
  );

  if (!account || !verifyPassword(password, account.passwordHash)) {
    res.status(401).json({ error: 'Invalid credentials. Access is restricted to authorized administrators.' });
    return;
  }

  account.lastLoginAt = new Date().toISOString();
  writeDb(db);

  const session = createSession(account.id);
  res.json({
    token: session.token,
    expiresAt: session.expiresAt,
    admin: toPublicAdmin(account),
  });
});

app.post('/api/admin/logout', (req: Request, res: Response) => {
  const token = extractBearerToken(req);
  if (token) revokeSession(token);
  res.json({ ok: true });
});

app.post('/api/admin/invites/accept', (req: Request, res: Response) => {
  const rawToken = sanitizeText(req.body?.inviteToken, 200);
  const username = sanitizeText(req.body?.username, 60).toLowerCase();
  const fullName = sanitizeText(req.body?.fullName, 100);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!rawToken || username.length < 3 || !/^[a-z0-9._-]+$/.test(username) || password.length < 8) {
    res.status(400).json({
      error: 'Provide a valid invite code, username (min 3 chars), and password (min 8 chars).',
    });
    return;
  }

  const db = readDb();
  const hashed = hashToken(rawToken);
  const invite = db.invites.find((inv) => {
    if (inv.used) return false;
    if (new Date(inv.expiresAt).getTime() <= Date.now()) return false;
    try {
      const a = Buffer.from(inv.tokenHash, 'hex');
      const b = Buffer.from(hashed, 'hex');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch {
      return false;
    }
  });

  if (!invite) {
    res.status(400).json({ error: 'Invitation code is invalid, expired, or already used.' });
    return;
  }

  if (db.admins.some((a) => a.username.toLowerCase() === username)) {
    res.status(409).json({ error: 'That username is already in use.' });
    return;
  }

  const now = new Date().toISOString();
  const newAdmin: AdminRecord = {
    id: `adm-${crypto.randomUUID()}`,
    username,
    fullName: fullName || invite.fullName,
    email: invite.email,
    role: invite.role,
    permissions: invite.permissions,
    passwordHash: hashPassword(password),
    active: true,
    createdAt: now,
    lastLoginAt: now,
  };

  invite.used = true;
  db.admins.push(newAdmin);
  writeDb(db);

  const session = createSession(newAdmin.id);
  res.status(201).json({
    token: session.token,
    expiresAt: session.expiresAt,
    admin: toPublicAdmin(newAdmin),
  });
});

// ==========================================
// PROTECTED ADMIN DASHBOARD ROUTES
// ==========================================

app.get('/api/admin/overview', requireAuth, (_req: AuthedRequest, res: Response) => {
  const db = readDb();
  const uniqueCustomers = new Set(db.orders.map((o) => o.primaryPhone.replace(/\D/g, '')));
  const stats: AdminOverviewStats = {
    totalOrders: db.orders.length,
    pendingOrders: db.orders.filter((o) => o.status === 'pending').length,
    confirmedOrders: db.orders.filter((o) => o.status === 'confirmed').length,
    processingOrders: db.orders.filter((o) => o.status === 'processing').length,
    shippedOrders: db.orders.filter((o) => o.status === 'shipped').length,
    deliveredOrders: db.orders.filter((o) => o.status === 'delivered').length,
    cancelledOrders: db.orders.filter((o) => o.status === 'cancelled').length,
    returnRequests: db.orders.filter(
      (o) => o.status === 'return_requested' || o.status === 'returned'
    ).length,
    totalRevenue: db.orders
      .filter((o) => o.status !== 'cancelled' && o.status !== 'returned')
      .reduce((acc, o) => acc + o.totalAmount, 0),
    deliveredRevenue: db.orders
      .filter((o) => o.status === 'delivered')
      .reduce((acc, o) => acc + o.totalAmount, 0),
    totalProducts: db.products.length,
    lowStockProducts: db.products.filter((p) => p.stockQty <= 5).length,
    totalCustomers: uniqueCustomers.size,
    unreadNotifications: db.notifications.filter((n) => !n.isRead).length,
  };

  const waConfig = getWhatsAppConfig(db.settings.ownerPhone);
  res.json({
    stats,
    settings: db.settings,
    notificationStatus: {
      whatsappConfigured:
        waConfig.cloudApiConfigured || Boolean((process.env.WHATSAPP_WEBHOOK_URL || '').trim()),
      smsConfigured: Boolean((process.env.SMS_WEBHOOK_URL || '').trim()),
      aiConfigured: Boolean(aiClient),
      recipientPhone: waConfig.recipientRaw,
    },
  });
});

// WhatsApp Business Cloud API Status, Secure Token Generator & Live Test
app.get(
  '/api/admin/whatsapp/status',
  requireAuth,
  (req: AuthedRequest, res: Response) => {
    const db = readDb();
    const cfg = getWhatsAppConfig(db.settings.ownerPhone);
    res.json({
      cloudApiConfigured: cfg.cloudApiConfigured,
      phoneNumberIdSet: Boolean(cfg.phoneNumberId),
      accessTokenSet: Boolean(cfg.accessToken),
      verifyTokenSet: Boolean(cfg.verifyToken),
      appSecretSet: Boolean(cfg.appSecret),
      templateConfigured: Boolean(cfg.templateName),
      templateName: cfg.templateName || null,
      apiVersion: cfg.apiVersion,
      webhookUrl: resolvePublicWebhookUrl(req),
      recipientPhoneDisplay: cfg.recipientRaw,
      recipientE164: cfg.recipientE164,
      recentWebhookEvents: (db.webhookEvents || []).slice(0, 15),
    });
  }
);

app.post(
  '/api/admin/whatsapp/generate-token',
  requireAuth,
  requireRoles('owner', 'admin'),
  (_req: AuthedRequest, res: Response) => {
    const verifyToken = crypto.randomBytes(32).toString('base64url');
    res.json({
      verifyToken,
      note: 'Copy this token and save it as WHATSAPP_VERIFY_TOKEN in Settings > Secrets AND paste the exact same token into Meta Developers > WhatsApp > Configuration.',
    });
  }
);

app.post(
  '/api/admin/whatsapp/test',
  requireAuth,
  requireRoles('owner', 'admin'),
  async (_req: AuthedRequest, res: Response) => {
    const db = readDb();
    const cfg = getWhatsAppConfig(db.settings.ownerPhone);
    if (!cfg.cloudApiConfigured) {
      res.status(400).json({
        error:
          'Meta WhatsApp Business Cloud API is not configured yet. Set WHATSAPP_PHONE_NUMBER_ID and WHATSAPP_ACCESS_TOKEN in Settings > Secrets first.',
      });
      return;
    }

    const testMessage = [
      `${db.settings.storeName} — Test Order Notification`,
      `Status: Connection test from Admin Dashboard`,
      `Time: ${new Date().toLocaleString('en-PK', { timeZone: 'Asia/Karachi' })}`,
      `Recipient: ${cfg.recipientRaw}`,
      `Your WhatsApp Business Cloud API integration is active.`,
    ].join('\n');

    const result = await sendMetaWhatsAppMessage({
      toE164: cfg.recipientE164,
      textMessage: testMessage,
      templateParams: [
        'TEST-0001',
        'Test Notification',
        cfg.recipientRaw,
        'Pakistan',
        'Connection Check x1',
        'PKR 0',
      ],
      config: cfg,
    });

    if (!result.ok) {
      res.status(502).json({
        error: result.statusNote,
        recipientE164: cfg.recipientE164,
      });
      return;
    }

    res.json({
      ok: true,
      status: 'sent',
      providerMessageId: result.providerMessageId,
      detail: result.statusNote,
      recipientE164: cfg.recipientE164,
    });
  }
);

function hasValidImageMagicBytes(buffer: Buffer, ext: string): boolean {
  if (buffer.length < 12) return false;
  if (ext === 'jpg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }
  if (ext === 'png') {
    return (
      buffer[0] === 0x89 &&
      buffer[1] === 0x50 &&
      buffer[2] === 0x4e &&
      buffer[3] === 0x47
    );
  }
  if (ext === 'webp') {
    return (
      buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buffer.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }
  return false;
}

// Safe image upload to /data/uploads (MIME, magic-bytes & size checked)
app.post('/api/admin/uploads', requireAuth, (req: AuthedRequest, res: Response) => {
  const dataUrl = typeof req.body?.dataUrl === 'string' ? req.body.dataUrl : '';
  const match = dataUrl.match(/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    res.status(400).json({ error: 'Only JPEG, PNG, and WebP images are supported.' });
    return;
  }
  const rawExt = match[1] === 'jpeg' ? 'jpg' : match[1];
  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length === 0 || buffer.length > 5 * 1024 * 1024) {
    res.status(400).json({ error: 'Image must be non-empty and 5 MB or smaller.' });
    return;
  }
  if (!hasValidImageMagicBytes(buffer, rawExt)) {
    res.status(400).json({ error: 'Uploaded file does not match a valid JPEG, PNG, or WebP image.' });
    return;
  }
  const filename = `prod_${crypto.randomUUID().replace(/-/g, '')}.${rawExt}`;
  const base = path.resolve(UPLOADS_DIR);
  if (!fs.existsSync(base)) fs.mkdirSync(base, { recursive: true });
  const target = path.resolve(base, filename);
  if (!target.startsWith(base + path.sep)) {
    res.status(400).json({ error: 'Invalid upload path.' });
    return;
  }
  fs.writeFileSync(target, buffer);
  res.status(201).json({ url: `/uploads/${filename}` });
});

// Admin-only full catalog listing (includes Draft / Unpublished / Imported products)
app.get('/api/admin/products', requireAuth, (_req: AuthedRequest, res: Response) => {
  const db = readDb();
  res.json({ products: db.products });
});

// Products CRUD
app.post('/api/admin/products', requireAuth, (req: AuthedRequest, res: Response) => {
  const body = req.body ?? {};
  const name = sanitizeText(body.name, 160);
  const description = sanitizeText(body.description, 2000);
  const categoryId = sanitizeText(body.categoryId, 80);
  const salePriceRaw = body.salePrice === '' || body.salePrice === undefined || body.salePrice === null ? NaN : Number(body.salePrice);
  const originalPriceRaw =
    body.originalPrice === '' || body.originalPrice === undefined || body.originalPrice === null
      ? salePriceRaw
      : Number(body.originalPrice);
  const stockQty = Math.max(0, Math.floor(Number(body.stockQty ?? 0) || 0));

  if (name.length < 2) {
    res.status(400).json({ error: 'Product name must be at least 2 characters.' });
    return;
  }
  if (!categoryId) {
    res.status(400).json({ error: 'Please select a product category.' });
    return;
  }
  if (!Number.isFinite(salePriceRaw) || salePriceRaw < 0) {
    res.status(400).json({ error: 'Sale price must be a valid number (0 or higher).' });
    return;
  }
  if (!Number.isFinite(originalPriceRaw) || originalPriceRaw < 0) {
    res.status(400).json({ error: 'Original price must be a valid non-negative number.' });
    return;
  }

  const db = readDb();
  if (!db.categories.some((c) => c.id === categoryId)) {
    res.status(400).json({ error: 'Selected category does not exist. Refresh and try again.' });
    return;
  }

  const rawImages: unknown[] = Array.isArray(body.images) ? body.images : [];
  const validImages: string[] = [];
  for (const rawU of rawImages.slice(0, 8)) {
    const trimmed = sanitizeText(rawU, 1200);
    if (!trimmed) continue;
    if (!isSafePublicImageUrl(trimmed)) {
      res.status(400).json({
        error: `Invalid image URL rejected: "${trimmed.slice(0, 80)}". Use an uploaded image or public http(s) URL.`,
      });
      return;
    }
    validImages.push(trimmed);
  }

  const highlights = Array.isArray(body.highlights)
    ? body.highlights
        .map((h: unknown) => sanitizeText(h, 200))
        .filter(Boolean)
        .slice(0, 10)
    : [];

  const variants = Array.isArray(body.variants)
    ? body.variants
        .map((v: unknown) => sanitizeText(v, 60))
        .filter(Boolean)
        .slice(0, 12)
    : undefined;

  const existingSkus = new Set(db.products.map((p) => p.sku.toUpperCase()));
  const requestedSku = sanitizeText(body.sku, 40).toUpperCase();
  if (requestedSku && existingSkus.has(requestedSku)) {
    res.status(409).json({
      error: `SKU "${requestedSku}" already exists. Leave SKU blank to auto-generate a unique code.`,
    });
    return;
  }

  const finalVideoUrl =
    typeof body.videoUrl === 'string' && body.videoUrl.trim()
      ? isSafePublicImageUrl(body.videoUrl.trim())
        ? body.videoUrl.trim().slice(0, 1200)
        : undefined
      : undefined;

  const now = new Date().toISOString();
  const product: Product = {
    id: `prod-${crypto.randomUUID().slice(0, 8)}`,
    sku: requestedSku || generateUniqueSku(existingSkus, 'MSM'),
    name,
    description,
    highlights,
    categoryId,
    originalPrice: originalPriceRaw >= salePriceRaw ? originalPriceRaw : salePriceRaw,
    salePrice: salePriceRaw,
    images: validImages,
    videoUrl: finalVideoUrl,
    stockQty: Number.isFinite(stockQty) ? stockQty : 0,
    isAvailable: body.isAvailable !== false,
    isPublished: body.isPublished !== false,
    isFeatured: Boolean(body.isFeatured),
    isBestSeller: Boolean(body.isBestSeller),
    isNewArrival: Boolean(body.isNewArrival),
    isSpecialOffer: Boolean(body.isSpecialOffer),
    isDemoCatalog: Boolean(body.isDemoCatalog),
    variants: variants && variants.length > 0 ? variants : undefined,
    sourcePlatform: 'manual',
    imageStatus: validImages.length > 0 ? 'unchecked' : undefined,
    demoRating: Math.min(5, Math.max(0, Number(body.demoRating ?? 4.8))),
    demoReviewCount: 0,
    createdAt: now,
    updatedAt: now,
  };

  db.products.unshift(product);
  writeDb(db);
  invalidateMartAiCache();
  res.status(201).json({ product });
});

app.put('/api/admin/products/:id', requireAuth, (req: AuthedRequest, res: Response) => {
  const id = sanitizeText(req.params.id, 80);
  const db = readDb();
  const idx = db.products.findIndex((p) => p.id === id);
  if (idx === -1) {
    res.status(404).json({ error: 'Product not found.' });
    return;
  }

  const current = db.products[idx];
  const body = req.body ?? {};
  const nextSale = body.salePrice !== undefined ? Number(body.salePrice) : current.salePrice;
  const nextOriginal =
    body.originalPrice !== undefined ? Number(body.originalPrice) : current.originalPrice;

  if (!Number.isFinite(nextSale) || nextSale < 0) {
    res.status(400).json({ error: 'Sale price must be a non-negative number.' });
    return;
  }
  if (!Number.isFinite(nextOriginal) || nextOriginal < 0) {
    res.status(400).json({ error: 'Original price must be a non-negative number.' });
    return;
  }

  const nextCategoryId =
    body.categoryId !== undefined ? sanitizeText(body.categoryId, 80) : current.categoryId;
  if (!db.categories.some((c) => c.id === nextCategoryId)) {
    res.status(400).json({ error: 'Selected category does not exist.' });
    return;
  }

  let nextSku = current.sku;
  if (body.sku !== undefined) {
    const reqSku = sanitizeText(body.sku, 40).toUpperCase();
    if (reqSku && reqSku !== current.sku.toUpperCase()) {
      const conflict = db.products.some((p) => p.id !== id && p.sku.toUpperCase() === reqSku);
      if (conflict) {
        res.status(409).json({ error: `SKU "${reqSku}" is already used by another product.` });
        return;
      }
      nextSku = reqSku;
    }
  }

  let nextImages = current.images;
  if (Array.isArray(body.images)) {
    const validImages: string[] = [];
    for (const rawU of body.images.slice(0, 8)) {
      const trimmed = sanitizeText(rawU, 1200);
      if (!trimmed) continue;
      if (!isSafePublicImageUrl(trimmed)) {
        res.status(400).json({
          error: `Invalid image URL rejected: "${trimmed.slice(0, 80)}".`,
        });
        return;
      }
      validImages.push(trimmed);
    }
    nextImages = validImages;
  }

  const nextHighlights = Array.isArray(body.highlights)
    ? body.highlights
        .map((h: unknown) => sanitizeText(h, 200))
        .filter(Boolean)
        .slice(0, 10)
    : current.highlights;

  const nextVariants =
    body.variants !== undefined
      ? Array.isArray(body.variants)
        ? body.variants
            .map((v: unknown) => sanitizeText(v, 60))
            .filter(Boolean)
            .slice(0, 12)
        : undefined
      : current.variants;

  const nextName =
    body.name !== undefined ? sanitizeText(body.name, 160) : current.name;
  if (nextName.length < 2) {
    res.status(400).json({ error: 'Product name must be at least 2 characters.' });
    return;
  }

  const imagesChanged =
    Array.isArray(body.images) && JSON.stringify(nextImages) !== JSON.stringify(current.images);

  const updated: Product = {
    ...current,
    sku: nextSku,
    name: nextName,
    description:
      body.description !== undefined ? sanitizeText(body.description, 2000) : current.description,
    highlights: nextHighlights,
    variants: nextVariants && nextVariants.length > 0 ? nextVariants : undefined,
    categoryId: nextCategoryId,
    salePrice: nextSale,
    originalPrice:
      Number.isFinite(nextOriginal) && nextOriginal >= nextSale ? nextOriginal : nextSale,
    images: nextImages,
    videoUrl:
      body.videoUrl !== undefined
        ? typeof body.videoUrl === 'string' && isSafePublicImageUrl(body.videoUrl.trim())
          ? body.videoUrl.trim().slice(0, 1200)
          : undefined
        : current.videoUrl,
    studioArtKey: nextImages.length > 0 ? undefined : current.studioArtKey,
    imageStatus: imagesChanged ? (nextImages.length > 0 ? 'unchecked' : undefined) : current.imageStatus,
    stockQty:
      body.stockQty !== undefined
        ? Math.max(0, Math.floor(Number(body.stockQty) || 0))
        : current.stockQty,
    isAvailable: body.isAvailable !== undefined ? Boolean(body.isAvailable) : current.isAvailable,
    isPublished: body.isPublished !== undefined ? Boolean(body.isPublished) : current.isPublished !== false,
    isFeatured: body.isFeatured !== undefined ? Boolean(body.isFeatured) : current.isFeatured,
    isBestSeller:
      body.isBestSeller !== undefined ? Boolean(body.isBestSeller) : current.isBestSeller,
    isNewArrival:
      body.isNewArrival !== undefined ? Boolean(body.isNewArrival) : current.isNewArrival,
    isSpecialOffer:
      body.isSpecialOffer !== undefined ? Boolean(body.isSpecialOffer) : current.isSpecialOffer,
    isDemoCatalog:
      body.isDemoCatalog !== undefined ? Boolean(body.isDemoCatalog) : current.isDemoCatalog,
    updatedAt: new Date().toISOString(),
  };

  db.products[idx] = updated;
  writeDb(db);
  invalidateMartAiCache();
  res.json({ product: updated });
});

app.delete(
  '/api/admin/products/:id',
  requireAuth,
  requireRoles('owner', 'admin'),
  (req: AuthedRequest, res: Response) => {
    const id = sanitizeText(req.params.id, 80);
    const db = readDb();
    const before = db.products.length;
    if (!db.products.some((p) => p.id === id)) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }
    createDbBackup('delete_product');
    db.products = db.products.filter((p) => p.id !== id);
    if (db.products.length === before) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }
    writeDb(db);
    invalidateMartAiCache();
    res.json({ ok: true });
  }
);

// Validate broken image URLs across products
app.post('/api/admin/products/validate-images', requireAuth, async (req: AuthedRequest, res: Response) => {
  const ids: string[] | null = Array.isArray(req.body?.productIds)
    ? req.body.productIds.map((x: unknown) => sanitizeText(x, 80)).filter(Boolean)
    : null;
  const db = readDb();
  const targets = ids
    ? db.products.filter((p) => ids.includes(p.id))
    : db.products.slice(0, 40);

  let okCount = 0;
  let brokenCount = 0;
  const now = new Date().toISOString();
  for (const prod of targets) {
    if (!prod.images || prod.images.length === 0) {
      prod.imageStatus = prod.studioArtKey ? 'ok' : 'broken';
    } else {
      const check = await validateImageUrl(prod.images[0]);
      prod.imageStatus = check;
    }
    if (prod.imageStatus === 'ok') okCount += 1;
    else brokenCount += 1;
    prod.updatedAt = now;
  }
  writeDb(db);
  res.json({ checked: targets.length, okCount, brokenCount, products: db.products });
});

// ==========================================
// MARKAZ IMPORT & DAILY AUTO-SYNC ROUTES
// ==========================================

let markazSyncInProgress = false;

function getConfiguredAutomatedSource(dbFeedUrl: string): {
  sourceType: 'api' | 'url';
  url: string;
  headers: Record<string, string>;
  label: string;
} | null {
  const envApiUrl = (process.env.MARKAZ_API_URL || '').trim();
  const envApiKey = (process.env.MARKAZ_API_KEY || '').trim();
  if (envApiUrl) {
    const analysis = analyzeMarkazUrl(envApiUrl);
    if (analysis.supportedForDirectImport) {
      const headers: Record<string, string> = {};
      if (envApiKey) headers.Authorization = `Bearer ${envApiKey}`;
      return {
        sourceType: 'api',
        url: envApiUrl,
        headers,
        label: 'Authorized Markaz API (MARKAZ_API_URL)',
      };
    }
  }
  if (dbFeedUrl.trim()) {
    const analysis = analyzeMarkazUrl(dbFeedUrl);
    if (analysis.supportedForDirectImport) {
      return {
        sourceType: 'url',
        url: dbFeedUrl.trim(),
        headers: {},
        label: dbFeedUrl.trim(),
      };
    }
  }
  return null;
}

async function executeScheduledOrManualSync(params: {
  sourceType: 'daily_scheduler' | 'manual_sync';
  createdBy: string;
}): Promise<{ record: MarkazImportRecord; importedCount: number }> {
  if (markazSyncInProgress) {
    throw new Error('Another catalog sync is already in progress. Please wait a moment.');
  }
  markazSyncInProgress = true;
  try {
    const db = readDb();
    const config = db.markazConfig;
    const now = new Date().toISOString();
    const nextScheduledSyncAt = computeNextScheduledSyncPkt(config);
    config.nextScheduledSyncAt = nextScheduledSyncAt;

    const autoSource = getConfiguredAutomatedSource(config.feedUrl);
    if (!autoSource) {
      const record: MarkazImportRecord = {
        id: `imp-${crypto.randomUUID().slice(0, 8)}`,
        sourceType: params.sourceType === 'daily_scheduler' ? 'daily_scheduler' : 'api',
        sourceLabel: 'No automated source configured',
        status: 'reminder',
        discovered: 0,
        imported: 0,
        updated: 0,
        skipped: 0,
        failed: 0,
        errors: [
          'Automated Markaz sync needs an authorized HTTPS JSON/CSV catalog feed URL or server environment API credentials (MARKAZ_API_URL / MARKAZ_API_KEY).',
        ],
        failedItems: [],
        summary:
          'Reminder: No automated feed configured — upload a Markaz CSV/JSON export file or configure an authorized feed URL.',
        nextScheduledSyncAt,
        createdAt: now,
        createdBy: params.createdBy,
      };
      db.importHistory.unshift(record);
      if (db.importHistory.length > 50) db.importHistory = db.importHistory.slice(0, 50);
      if (params.sourceType === 'daily_scheduler') {
        config.lastAutoSyncDate = getPktDateAndTime().dateStr;
      }
      writeDb(db);
      return { record, importedCount: 0 };
    }

    let fetched: { content: string; contentType: string; finalUrl: string };
    try {
      fetched = await fetchAuthorizedFeed(autoSource.url, autoSource.headers);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to fetch catalog feed.';
      const record: MarkazImportRecord = {
        id: `imp-${crypto.randomUUID().slice(0, 8)}`,
        sourceType: params.sourceType === 'daily_scheduler' ? 'daily_scheduler' : autoSource.sourceType,
        sourceLabel: autoSource.label,
        status: 'failed',
        discovered: 0,
        imported: 0,
        updated: 0,
        skipped: 0,
        failed: 1,
        errors: [message],
        failedItems: [],
        summary: `Sync failed: ${message}`,
        nextScheduledSyncAt,
        createdAt: now,
        createdBy: params.createdBy,
      };
      db.importHistory.unshift(record);
      if (db.importHistory.length > 50) db.importHistory = db.importHistory.slice(0, 50);
      if (params.sourceType === 'daily_scheduler') {
        config.lastAutoSyncDate = getPktDateAndTime().dateStr;
      }
      writeDb(db);
      return { record, importedCount: 0 };
    }

    const isCsv =
      fetched.contentType.includes('text/csv') ||
      autoSource.url.toLowerCase().endsWith('.csv') ||
      (!fetched.content.trim().startsWith('[') && !fetched.content.trim().startsWith('{'));
    const parsed = parseCatalogInput(isCsv ? 'csv' : 'json', fetched.content);
    if (parsed.parseError) {
      const record: MarkazImportRecord = {
        id: `imp-${crypto.randomUUID().slice(0, 8)}`,
        sourceType: params.sourceType === 'daily_scheduler' ? 'daily_scheduler' : autoSource.sourceType,
        sourceLabel: autoSource.label,
        status: 'failed',
        discovered: 0,
        imported: 0,
        updated: 0,
        skipped: 0,
        failed: 1,
        errors: [parsed.parseError],
        failedItems: [],
        summary: `Sync failed: ${parsed.parseError}`,
        nextScheduledSyncAt,
        createdAt: now,
        createdBy: params.createdBy,
      };
      db.importHistory.unshift(record);
      if (db.importHistory.length > 50) db.importHistory = db.importHistory.slice(0, 50);
      if (params.sourceType === 'daily_scheduler') {
        config.lastAutoSyncDate = getPktDateAndTime().dateStr;
      }
      writeDb(db);
      return { record, importedCount: 0 };
    }

    const result = await runMarkazCatalogImport({
      db,
      rawItems: parsed.items,
      sourceType: params.sourceType === 'daily_scheduler' ? 'daily_scheduler' : autoSource.sourceType,
      sourceLabel: autoSource.label,
      config,
      createdBy: params.createdBy,
      isFullCatalogSync: true,
      sourcePlatform: 'markaz',
    });
    if (params.sourceType === 'daily_scheduler') {
      config.lastAutoSyncDate = getPktDateAndTime().dateStr;
    }
    writeDb(db);
    invalidateMartAiCache();
    return { record: result.record, importedCount: result.importedProducts.length };
  } finally {
    markazSyncInProgress = false;
  }
}

app.get('/api/admin/markaz/status', requireAuth, (_req: AuthedRequest, res: Response) => {
  const db = readDb();
  const nextScheduledSyncAt = computeNextScheduledSyncPkt(db.markazConfig);
  const envApiUrl = (process.env.MARKAZ_API_URL || '').trim();
  const envApiKeySet = Boolean((process.env.MARKAZ_API_KEY || '').trim());
  const autoSource = getConfiguredAutomatedSource(db.markazConfig.feedUrl);
  res.json({
    config: { ...db.markazConfig, nextScheduledSyncAt },
    apiUrlConfigured: Boolean(envApiUrl),
    apiKeyConfigured: envApiKeySet,
    automatedSourceActive: Boolean(autoSource),
    automatedSourceLabel: autoSource?.label || null,
    syncInProgress: markazSyncInProgress,
    history: db.importHistory,
    nextScheduledSyncAt,
    pktNow: getPktDateAndTime(),
  });
});

app.put(
  '/api/admin/markaz/config',
  requireAuth,
  requireRoles('owner', 'admin'),
  (req: AuthedRequest, res: Response) => {
    const body = req.body ?? {};
    const db = readDb();
    const timeStr = sanitizeText(body.dailySyncTimePkt, 10) || db.markazConfig.dailySyncTimePkt;
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(timeStr)) {
      res.status(400).json({ error: 'Daily sync time must use 24-hour HH:MM format (e.g. 09:00).' });
      return;
    }

    const feedUrl = typeof body.feedUrl === 'string' ? body.feedUrl.trim() : db.markazConfig.feedUrl;
    if (feedUrl) {
      const analysis = analyzeMarkazUrl(feedUrl);
      if (!analysis.supportedForDirectImport) {
        res.status(400).json({ error: analysis.message });
        return;
      }
    }

    const margin = Number(body.profitMarginPct ?? db.markazConfig.profitMarginPct);
    const maxNew = Number(body.maxNewProductsPerSync ?? db.markazConfig.maxNewProductsPerSync);
    const minPrice = Number(body.minSellingPrice ?? db.markazConfig.minSellingPrice);
    const maxPrice = Number(body.maxSellingPrice ?? db.markazConfig.maxSellingPrice);

    if (!Number.isFinite(margin) || margin < 0 || margin > 300) {
      res.status(400).json({ error: 'Profit margin must be between 0% and 300%.' });
      return;
    }
    if (!Number.isFinite(maxNew) || maxNew < 1 || maxNew > 500) {
      res.status(400).json({ error: 'Max products per sync must be between 1 and 500.' });
      return;
    }
    if (!Number.isFinite(minPrice) || minPrice < 0 || !Number.isFinite(maxPrice) || maxPrice < 0) {
      res.status(400).json({ error: 'Price limits must be zero or positive numbers.' });
      return;
    }
    if (maxPrice > 0 && minPrice > maxPrice) {
      res.status(400).json({ error: 'Minimum selling price cannot exceed maximum selling price.' });
      return;
    }

    const nextConfig = {
      ...db.markazConfig,
      dailySyncEnabled: Boolean(body.dailySyncEnabled),
      dailySyncTimePkt: timeStr,
      selectedCategories: Array.isArray(body.selectedCategories)
        ? body.selectedCategories.map((c: unknown) => sanitizeText(c, 80)).filter(Boolean).slice(0, 30)
        : db.markazConfig.selectedCategories,
      maxNewProductsPerSync: Math.floor(maxNew),
      minSellingPrice: Math.round(minPrice),
      maxSellingPrice: Math.round(maxPrice),
      profitMarginPct: Math.round(margin * 10) / 10,
      autoPublish: Boolean(body.autoPublish),
      validateImages: body.validateImages !== false,
      detectDuplicates: body.detectDuplicates !== false,
      feedUrl,
    };
    nextConfig.nextScheduledSyncAt = computeNextScheduledSyncPkt(nextConfig);
    db.markazConfig = nextConfig;
    writeDb(db);
    res.json({ config: nextConfig });
  }
);

app.post('/api/admin/markaz/validate-url', requireAuth, (req: AuthedRequest, res: Response) => {
  const url = typeof req.body?.url === 'string' ? req.body.url : '';
  const analysis = analyzeMarkazUrl(url);
  res.json({ analysis });
});

app.post(
  '/api/admin/markaz/import',
  requireAuth,
  requireRoles('owner', 'admin'),
  async (req: AuthedRequest, res: Response) => {
    const body = req.body ?? {};
    const sourceType = sanitizeText(body.sourceType, 20) as 'csv' | 'json' | 'url';
    const rawContent = typeof body.rawContent === 'string' ? body.rawContent : '';
    const url = typeof body.url === 'string' ? body.url.trim() : '';
    const fileName = sanitizeText(body.fileName, 120);

    if (markazSyncInProgress) {
      res.status(409).json({ error: 'Another import is currently running. Please wait.' });
      return;
    }

    const db = readDb();
    const override = body.optionsOverride && typeof body.optionsOverride === 'object' ? body.optionsOverride : {};
    const runConfig = {
      ...db.markazConfig,
      profitMarginPct:
        override.profitMarginPct !== undefined && Number.isFinite(Number(override.profitMarginPct))
          ? Math.max(0, Math.min(300, Number(override.profitMarginPct)))
          : db.markazConfig.profitMarginPct,
      autoPublish:
        override.autoPublish !== undefined ? Boolean(override.autoPublish) : db.markazConfig.autoPublish,
      validateImages:
        override.validateImages !== undefined ? Boolean(override.validateImages) : db.markazConfig.validateImages,
      detectDuplicates:
        override.detectDuplicates !== undefined ? Boolean(override.detectDuplicates) : db.markazConfig.detectDuplicates,
    };

    markazSyncInProgress = true;
    try {
      let items: Record<string, unknown>[] = [];
      let sourceLabel = fileName || 'Manual import';
      let effectiveSourceType: MarkazImportRecord['sourceType'] = 'csv';

      if (sourceType === 'url') {
        const analysis = analyzeMarkazUrl(url);
        if (!analysis.supportedForDirectImport) {
          res.status(400).json({ error: analysis.message, analysis });
          return;
        }
        const fetched = await fetchAuthorizedFeed(url);
        const isCsv =
          fetched.contentType.includes('text/csv') ||
          url.toLowerCase().endsWith('.csv') ||
          (!fetched.content.trim().startsWith('[') && !fetched.content.trim().startsWith('{'));
        const parsed = parseCatalogInput(isCsv ? 'csv' : 'json', fetched.content);
        if (parsed.parseError) {
          res.status(400).json({ error: parsed.parseError });
          return;
        }
        items = parsed.items;
        sourceLabel = url;
        effectiveSourceType = 'url';
      } else if (sourceType === 'csv' || sourceType === 'json') {
        const parsed = parseCatalogInput(sourceType, rawContent);
        if (parsed.parseError) {
          res.status(400).json({ error: parsed.parseError });
          return;
        }
        items = parsed.items;
        sourceLabel = fileName || `Pasted ${sourceType.toUpperCase()} catalog`;
        effectiveSourceType = sourceType;
      } else {
        res.status(400).json({ error: 'Choose a valid import source: CSV, JSON, or authorized feed URL.' });
        return;
      }

      const result = await runMarkazCatalogImport({
        db,
        rawItems: items,
        sourceType: effectiveSourceType,
        sourceLabel,
        config: runConfig,
        createdBy: req.admin?.fullName || 'Admin',
        isFullCatalogSync: sourceType === 'url',
        sourcePlatform: sourceType === 'csv' ? 'csv_import' : 'markaz',
      });
      writeDb(db);
      invalidateMartAiCache();
      res.status(201).json({
        record: result.record,
        products: db.products,
        importedCount: result.importedProducts.length,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Product import failed.',
      });
    } finally {
      markazSyncInProgress = false;
    }
  }
);

app.post(
  '/api/admin/markaz/sync-now',
  requireAuth,
  requireRoles('owner', 'admin'),
  async (req: AuthedRequest, res: Response) => {
    try {
      const result = await executeScheduledOrManualSync({
        sourceType: 'manual_sync',
        createdBy: req.admin?.fullName || 'Admin',
      });
      const db = readDb();
      res.json({
        record: result.record,
        products: db.products,
        config: db.markazConfig,
      });
    } catch (err) {
      res.status(409).json({ error: err instanceof Error ? err.message : 'Sync failed.' });
    }
  }
);

app.post(
  '/api/admin/markaz/history/:id/retry',
  requireAuth,
  requireRoles('owner', 'admin'),
  async (req: AuthedRequest, res: Response) => {
    const id = sanitizeText(req.params.id, 80);
    const db = readDb();
    const orig = db.importHistory.find((h) => h.id === id);
    if (!orig) {
      res.status(404).json({ error: 'Import record not found.' });
      return;
    }
    const retryItems = orig.failedItems
      .map((fi) => fi.rawItem)
      .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object');
    if (retryItems.length === 0) {
      res.status(400).json({ error: 'No retryable failed rows were saved on this import record.' });
      return;
    }
    try {
      const result = await runMarkazCatalogImport({
        db,
        rawItems: retryItems,
        sourceType: orig.sourceType,
        sourceLabel: `Retry: ${orig.sourceLabel}`,
        config: db.markazConfig,
        createdBy: req.admin?.fullName || 'Admin',
        isFullCatalogSync: false,
        sourcePlatform: orig.sourceType === 'csv' ? 'csv_import' : 'markaz',
      });
      writeDb(db);
      invalidateMartAiCache();
      res.json({ record: result.record, products: db.products });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Retry failed.' });
    }
  }
);

// Categories CRUD & Reorder
app.post('/api/admin/categories', requireAuth, (req: AuthedRequest, res: Response) => {
  const name = sanitizeText(req.body?.name, 80);
  const description = sanitizeText(req.body?.description, 240);
  const accentFrom = sanitizeText(req.body?.accentFrom, 20) || '#064E3B';
  const accentTo = sanitizeText(req.body?.accentTo, 20) || '#047857';

  if (name.length < 2) {
    res.status(400).json({ error: 'Category name is required.' });
    return;
  }

  const db = readDb();
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '');

  const category: Category = {
    id: `cat-${crypto.randomUUID().slice(0, 8)}`,
    name,
    slug: slug || `category-${Date.now()}`,
    description,
    accentFrom: /^#[0-9a-fA-F]{6}$/.test(accentFrom) ? accentFrom : '#064E3B',
    accentTo: /^#[0-9a-fA-F]{6}$/.test(accentTo) ? accentTo : '#047857',
    order: db.categories.length + 1,
    iconKey: 'tag',
  };
  db.categories.push(category);
  writeDb(db);
  invalidateMartAiCache();
  res.status(201).json({ category });
});

app.put('/api/admin/categories/:id', requireAuth, (req: AuthedRequest, res: Response) => {
  const id = sanitizeText(req.params.id, 80);
  const db = readDb();
  const cat = db.categories.find((c) => c.id === id);
  if (!cat) {
    res.status(404).json({ error: 'Category not found.' });
    return;
  }
  if (req.body?.name !== undefined) {
    const nextName = sanitizeText(req.body.name, 80);
    if (nextName.length >= 2) {
      cat.name = nextName;
      cat.slug = nextName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/(^-|-$)/g, '');
    }
  }
  if (req.body?.description !== undefined) {
    cat.description = sanitizeText(req.body.description, 240);
  }
  if (typeof req.body?.accentFrom === 'string' && /^#[0-9a-fA-F]{6}$/.test(req.body.accentFrom)) {
    cat.accentFrom = req.body.accentFrom;
  }
  if (typeof req.body?.accentTo === 'string' && /^#[0-9a-fA-F]{6}$/.test(req.body.accentTo)) {
    cat.accentTo = req.body.accentTo;
  }
  writeDb(db);
  invalidateMartAiCache();
  res.json({ category: cat });
});

app.post('/api/admin/categories/reorder', requireAuth, (req: AuthedRequest, res: Response) => {
  const orderedIds = Array.isArray(req.body?.orderedIds) ? req.body.orderedIds : [];
  const db = readDb();
  const idOrder = new Map<string, number>();
  orderedIds.forEach((cid: unknown, index: number) => {
    if (typeof cid === 'string') idOrder.set(cid, index + 1);
  });
  db.categories.forEach((c, idx) => {
    c.order = idOrder.get(c.id) ?? orderedIds.length + idx + 1;
  });
  db.categories.sort((a, b) => a.order - b.order);
  writeDb(db);
  res.json({ categories: db.categories });
});

app.delete(
  '/api/admin/categories/:id',
  requireAuth,
  requireRoles('owner', 'admin'),
  (req: AuthedRequest, res: Response) => {
    const id = sanitizeText(req.params.id, 80);
    const db = readDb();
    if (db.products.some((p) => p.categoryId === id)) {
      res.status(400).json({
        error: 'Cannot delete a category that still contains products. Reassign those products first.',
      });
      return;
    }
    const before = db.categories.length;
    db.categories = db.categories.filter((c) => c.id !== id);
    if (db.categories.length === before) {
      res.status(404).json({ error: 'Category not found.' });
      return;
    }
    writeDb(db);
    invalidateMartAiCache();
    res.json({ ok: true });
  }
);

// Orders, Customers, Notifications & Inquiries
const ALLOWED_STATUSES: OrderStatus[] = [
  'pending',
  'confirmed',
  'processing',
  'shipped',
  'delivered',
  'cancelled',
  'return_requested',
  'returned',
];

// Authenticated Real-Time Order Stream (SSE)
app.get('/api/admin/orders/stream', requireAuth, (_req: AuthedRequest, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const clientId = crypto.randomUUID();
  adminStreamClients.set(clientId, { id: clientId, res });
  res.write(`data: ${JSON.stringify({ type: 'connected' })}\n\n`);

  const keepAlive = setInterval(() => {
    try {
      if (!res.writableEnded && !res.destroyed) {
        res.write(`data: ${JSON.stringify({ type: 'heartbeat' })}\n\n`);
      }
    } catch {
      clearInterval(keepAlive);
      adminStreamClients.delete(clientId);
    }
  }, 25_000);

  res.on('close', () => {
    clearInterval(keepAlive);
    adminStreamClients.delete(clientId);
  });
});

app.get('/api/admin/orders', requireAuth, (_req: AuthedRequest, res: Response) => {
  const db = readDb();
  res.json({ orders: db.orders });
});

app.patch('/api/admin/orders/:id/status', requireAuth, (req: AuthedRequest, res: Response) => {
  const id = sanitizeText(req.params.id, 80);
  const status = sanitizeText(req.body?.status, 40) as OrderStatus;
  if (!ALLOWED_STATUSES.includes(status)) {
    res.status(400).json({ error: 'Invalid order status.' });
    return;
  }
  const db = readDb();
  const order = db.orders.find((o) => o.id === id);
  if (!order) {
    res.status(404).json({ error: 'Order not found.' });
    return;
  }
  order.status = status;
  order.updatedAt = new Date().toISOString();
  writeDb(db);
  broadcastAdminEvent({
    type: 'order_updated',
    orderNumber: order.orderNumber,
    status: order.status,
  });
  res.json({ order });
});

app.get('/api/admin/orders/export', requireAuth, (_req: AuthedRequest, res: Response) => {
  const db = readDb();
  const csvEscape = (val: unknown): string => {
    const str = String(val ?? '');
    const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
    return `"${safe.replace(/"/g, '""')}"`;
  };
  const header = [
    'Order Number',
    'Date',
    'Status',
    'Customer Name',
    'Primary Phone',
    'Secondary Phone',
    'City',
    'Province',
    'Delivery Address',
    'Items',
    'Subtotal (PKR)',
    'Delivery (PKR)',
    'Total (PKR)',
    'Notes',
  ].join(',');
  const rows = db.orders.map((o) =>
    [
      o.orderNumber,
      o.createdAt,
      o.status,
      o.customerName,
      o.primaryPhone,
      o.secondaryPhone || '',
      o.city,
      o.province,
      o.deliveryAddress,
      o.items.map((i) => `${i.name} x${i.quantity}`).join('; '),
      o.subtotal,
      o.deliveryCharge,
      o.totalAmount,
      o.orderNotes || '',
    ]
      .map(csvEscape)
      .join(',')
  );
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="ma-super-mart-orders.csv"');
  res.send([header, ...rows].join('\n'));
});

app.get('/api/admin/notifications', requireAuth, (_req: AuthedRequest, res: Response) => {
  const db = readDb();
  res.json({ notifications: db.notifications, inquiries: db.inquiries });
});

app.post(
  '/api/admin/notifications/:id/read',
  requireAuth,
  (req: AuthedRequest, res: Response) => {
    const db = readDb();
    const item = db.notifications.find((n) => n.id === req.params.id);
    if (item) {
      item.isRead = true;
      writeDb(db);
    }
    res.json({ ok: true });
  }
);

app.post(
  '/api/admin/notifications/:id/retry',
  requireAuth,
  async (req: AuthedRequest, res: Response) => {
    const id = sanitizeText(req.params.id, 120);
    const db = readDb();
    const notif = db.notifications.find((n) => n.id === id);
    if (!notif) {
      res.status(404).json({ error: 'Notification record not found.' });
      return;
    }
    const order = db.orders.find((o) => o.id === notif.orderId);
    if (!order) {
      res.status(404).json({ error: 'Associated order record not found.' });
      return;
    }
    const freshDispatch = await dispatchOrderNotification(
      order,
      db.settings.ownerPhone,
      db.settings.storeName
    );
    const latestDb = readDb();
    const target = latestDb.notifications.find((n) => n.id === id);
    if (target) {
      target.recipientPhone = freshDispatch.recipientPhone;
      target.channel = freshDispatch.channel;
      target.deliveryStatus = freshDispatch.deliveryStatus;
      target.providerMessageId = freshDispatch.providerMessageId;
      target.statusNote = freshDispatch.statusNote;
      target.messageText = freshDispatch.messageText;
      target.updatedAt = new Date().toISOString();
      writeDb(latestDb);
      broadcastAdminEvent({
        type: 'notification_updated',
        orderNumber: order.orderNumber,
        deliveryStatus: target.deliveryStatus,
      });
      res.json({ ok: target.deliveryStatus === 'sent', notification: target });
      return;
    }
    res.status(404).json({ error: 'Notification record not found.' });
  }
);

app.post(
  '/api/admin/inquiries/:id/resolve',
  requireAuth,
  (req: AuthedRequest, res: Response) => {
    const db = readDb();
    const inq = db.inquiries.find((i) => i.id === req.params.id);
    if (inq) {
      inq.status = inq.status === 'resolved' ? 'open' : 'resolved';
      writeDb(db);
    }
    res.json({ ok: true, inquiries: db.inquiries });
  }
);

// Settings (Owner & Admin)
app.put(
  '/api/admin/settings',
  requireAuth,
  requireRoles('owner', 'admin'),
  (req: AuthedRequest, res: Response) => {
    const db = readDb();
    const b = req.body ?? {};
    if (b.storeName !== undefined) db.settings.storeName = sanitizeText(b.storeName, 80) || db.settings.storeName;
    if (b.ownerName !== undefined) db.settings.ownerName = sanitizeText(b.ownerName, 100) || db.settings.ownerName;
    if (b.ownerPhone !== undefined) db.settings.ownerPhone = sanitizeText(b.ownerPhone, 30) || db.settings.ownerPhone;
    if (b.secondaryContactName !== undefined) db.settings.secondaryContactName = sanitizeText(b.secondaryContactName, 100);
    if (b.secondaryContactPhone !== undefined) db.settings.secondaryContactPhone = sanitizeText(b.secondaryContactPhone, 30);
    if (b.announcementText !== undefined) {
      db.settings.announcementText = sanitizeText(b.announcementText, 220);
    }
    if (b.standardDeliveryFee !== undefined && Number.isFinite(Number(b.standardDeliveryFee))) {
      db.settings.standardDeliveryFee = Math.max(0, Math.round(Number(b.standardDeliveryFee)));
    }
    if (b.freeDeliveryThreshold !== undefined && Number.isFinite(Number(b.freeDeliveryThreshold))) {
      db.settings.freeDeliveryThreshold = Math.max(0, Math.round(Number(b.freeDeliveryThreshold)));
    }
    if (b.supportHours !== undefined) db.settings.supportHours = sanitizeText(b.supportHours, 120);
    if (b.storeEmail !== undefined) db.settings.storeEmail = sanitizeText(b.storeEmail, 120);
    if (b.returnWindowDays !== undefined && Number.isFinite(Number(b.returnWindowDays))) {
      db.settings.returnWindowDays = Math.max(1, Math.min(60, Math.round(Number(b.returnWindowDays))));
    }
    writeDb(db);
    invalidateMartAiCache();
    res.json({ settings: db.settings });
  }
);

// Owner-Only Admin Management
app.get(
  '/api/admin/team',
  requireAuth,
  requireRoles('owner'),
  (_req: AuthedRequest, res: Response) => {
    const db = readDb();
    res.json({
      admins: db.admins.map(toPublicAdmin),
      invites: db.invites.map((inv) => ({
        id: inv.id,
        tokenPreview: inv.tokenPreview,
        fullName: inv.fullName,
        email: inv.email,
        role: inv.role,
        permissions: inv.permissions,
        createdBy: inv.createdBy,
        expiresAt: inv.expiresAt,
        used: inv.used,
        createdAt: inv.createdAt,
      })),
    });
  }
);

app.post(
  '/api/admin/team/invites',
  requireAuth,
  requireRoles('owner'),
  (req: AuthedRequest, res: Response) => {
    const fullName = sanitizeText(req.body?.fullName, 100);
    const email = sanitizeText(req.body?.email, 120);
    const role: Exclude<AdminRole, 'owner'> =
      req.body?.role === 'admin' ? 'admin' : 'manager';
    const permissions = Array.isArray(req.body?.permissions)
      ? req.body.permissions.map((p: unknown) => sanitizeText(p, 40)).filter(Boolean)
      : role === 'admin'
        ? ['products', 'categories', 'orders', 'inventory', 'settings']
        : ['products', 'orders', 'inventory'];

    if (fullName.length < 2) {
      res.status(400).json({ error: 'Please enter the administrator or manager full name.' });
      return;
    }

    const db = readDb();
    const rawToken = generateOpaqueToken();
    const now = Date.now();
    const invite: AdminInviteRecord = {
      id: `inv-${crypto.randomUUID().slice(0, 8)}`,
      tokenHash: hashToken(rawToken),
      tokenPreview: `${rawToken.slice(0, 6)}...${rawToken.slice(-4)}`,
      fullName,
      email: email || undefined,
      role,
      permissions,
      createdBy: req.admin?.fullName || db.settings.ownerName,
      expiresAt: new Date(now + 7 * 24 * 60 * 60 * 1000).toISOString(),
      used: false,
      createdAt: new Date(now).toISOString(),
    };
    db.invites.unshift(invite);
    writeDb(db);

    res.status(201).json({
      inviteCode: rawToken, // Shown once to the owner to share securely
      invite: {
        id: invite.id,
        tokenPreview: invite.tokenPreview,
        fullName: invite.fullName,
        email: invite.email,
        role: invite.role,
        permissions: invite.permissions,
        createdBy: invite.createdBy,
        expiresAt: invite.expiresAt,
        used: invite.used,
        createdAt: invite.createdAt,
      },
    });
  }
);

app.put(
  '/api/admin/team/:id',
  requireAuth,
  requireRoles('owner'),
  (req: AuthedRequest, res: Response) => {
    const id = sanitizeText(req.params.id, 80);
    const db = readDb();
    const target = db.admins.find((a) => a.id === id);
    if (!target) {
      res.status(404).json({ error: 'Administrator account not found.' });
      return;
    }
    if (req.body?.fullName !== undefined) {
      target.fullName = sanitizeText(req.body.fullName, 100) || target.fullName;
    }
    if (req.body?.email !== undefined) {
      target.email = sanitizeText(req.body.email, 120) || undefined;
    }
    if (target.role !== 'owner') {
      if (req.body?.role === 'admin' || req.body?.role === 'manager') {
        target.role = req.body.role;
      }
      if (Array.isArray(req.body?.permissions)) {
        target.permissions = req.body.permissions
          .map((p: unknown) => sanitizeText(p, 40))
          .filter(Boolean);
      }
      if (req.body?.active !== undefined) {
        target.active = Boolean(req.body.active);
        if (!target.active) {
          db.sessions = db.sessions.filter((s) => s.adminId !== target.id);
        }
      }
    }
    writeDb(db);
    res.json({ admin: toPublicAdmin(target) });
  }
);

app.delete(
  '/api/admin/team/:id',
  requireAuth,
  requireRoles('owner'),
  (req: AuthedRequest, res: Response) => {
    const id = sanitizeText(req.params.id, 80);
    const db = readDb();
    const target = db.admins.find((a) => a.id === id);
    if (!target) {
      res.status(404).json({ error: 'Administrator not found.' });
      return;
    }
    if (target.role === 'owner') {
      res.status(400).json({ error: 'The main owner account cannot be removed.' });
      return;
    }
    db.admins = db.admins.filter((a) => a.id !== id);
    db.sessions = db.sessions.filter((s) => s.adminId !== id);
    writeDb(db);
    res.json({ ok: true });
  }
);

// ==========================================
// VITE MIDDLEWARE (DEV) / STATIC DIST (PROD)
// ==========================================

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const port = Number(process.env.PORT || 3000);

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found' });
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    try {
      getMartAiBase();
    } catch {
      // warm-up is best-effort
    }
    // Daily Markaz sync scheduler (checks every 60s in Asia/Karachi time)
    setInterval(() => {
      try {
        const db = readDb();
        if (!db.markazConfig.dailySyncEnabled) return;
        const { dateStr, timeStr } = getPktDateAndTime();
        if (db.markazConfig.lastAutoSyncDate === dateStr) return;
        if (timeStr >= db.markazConfig.dailySyncTimePkt && !markazSyncInProgress) {
          void executeScheduledOrManualSync({
            sourceType: 'daily_scheduler',
            createdBy: 'Daily Auto-Sync Scheduler',
          });
        }
      } catch {
        // non-fatal scheduler tick error
      }
    }, 60_000);
    console.log(`MA SUPER MART server listening on http://localhost:${port}`);
  });
}

startServer();
