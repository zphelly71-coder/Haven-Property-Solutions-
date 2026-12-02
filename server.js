
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { MongoClient, ObjectId } = require("mongodb");
const crypto = require("crypto");
const path = require("path");
const bcrypt = require("bcryptjs");
const {
  resolveLandlordWorkspace,
  getLandlordPropertyFilter
} = require("./workspace-login");

const app = express();
app.set("trust proxy", 1);

const PORT = process.env.PORT || 3000;
const WORKSPACE_AUTH_ENABLED =
  process.env.WORKSPACE_AUTH_ENABLED === "true";
const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME =
  process.env.MONGODB_DB || "haven_property_solutions";
const MPESA_CONSUMER_KEY = process.env.MPESA_CONSUMER_KEY;
const MPESA_CONSUMER_SECRET = process.env.MPESA_CONSUMER_SECRET;
const MPESA_PASSKEY = process.env.MPESA_PASSKEY;
const MPESA_CALLBACK_URL = process.env.MPESA_CALLBACK_URL;
const MPESA_SHORTCODE = process.env.MPESA_SHORTCODE || "174379";
const MPESA_ENVIRONMENT = process.env.MPESA_ENVIRONMENT || "sandbox";

const AT_USERNAME = process.env.AT_USERNAME || "sandbox";
const AT_API_KEY = process.env.AT_API_KEY;
const AT_ENVIRONMENT = process.env.AT_ENVIRONMENT || "sandbox";

async function sendTenantInvitationSMS(phoneNumber, message) {
  if (!AT_API_KEY) {
    throw new Error("Africa's Talking API key is not configured");
  }

  const baseUrl = AT_ENVIRONMENT === "production"
    ? "https://api.africastalking.com"
    : "https://api.sandbox.africastalking.com";

  const body = new URLSearchParams({
    username: AT_USERNAME,
    to: phoneNumber,
    message
  });

  const response = await fetch(
    `${baseUrl}/version1/messaging`,
    {
      method: "POST",
      headers: {
        "apiKey": AT_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: body.toString(),
      signal: AbortSignal.timeout(20000)
    }
  );

  const data = await response.json().catch(() => ({}));

  const recipient = data.SMSMessageData?.Recipients?.[0];
  const code = Number(recipient?.statusCode);

  if (!response.ok || !recipient || code < 100 || code >= 200) {
    throw new Error("Africa's Talking could not accept the SMS");
  }

  return {
    messageId: recipient.messageId || "",
    status: recipient.status || "Accepted"
  };
}

function normalizeKenyanPhone(value) {
  const phone = String(value || "").replace(/[\s()-]/g, "");

  if (/^0[71]\d{8}$/.test(phone)) {
    return "+254" + phone.slice(1);
  }

  if (/^254[71]\d{8}$/.test(phone)) {
    return "+" + phone;
  }

  if (/^\+254[71]\d{8}$/.test(phone)) {
    return phone;
  }

  return null;
}


const MPESA_BASE_URL =
  MPESA_ENVIRONMENT === "production"
    ? "https://api.safaricom.co.ke"
    : "https://sandbox.safaricom.co.ke";
const allowedOrigins = [
  "https://zphelly71-coder.github.io",
  "https://hoppscotch.io"
];

app.use(cors({
  origin: function (origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not allowed by CORS"));
  },
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  optionsSuccessStatus: 204
}));
app.use(express.json());

let db;
let mongoClient;
const adminSessions = new Map();
const landlordSessions = new Map();
const tenantSessions = new Map();
const superAdminSessions = new Map();
const SESSION_DURATION = 2 * 60 * 60 * 1000;

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCKOUT_MS = 15 * 60 * 1000;
const LOGIN_ATTEMPTS_COLLECTION = "admin_login_attempts";

function getLoginClientKey(req, secret) {
  const clientIp = req.ip || req.socket.remoteAddress || "unknown";

  return crypto
    .createHmac("sha256", secret)
    .update(clientIp)
    .digest("hex");
}

function safeCompare(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  if (first.length !== second.length) {
    return false;
  }

  return crypto.timingSafeEqual(first, second);
}

async function getMpesaAccessToken() {
  if (!MPESA_CONSUMER_KEY || !MPESA_CONSUMER_SECRET) {
    throw new Error("Daraja credentials are not configured");
  }

  const credentials = Buffer.from(
    `${MPESA_CONSUMER_KEY}:${MPESA_CONSUMER_SECRET}`
  ).toString("base64");

  const response = await fetch(
    `${MPESA_BASE_URL}/oauth/v1/generate?grant_type=client_credentials`,
    {
      method: "GET",
      headers: {
        Authorization: `Basic ${credentials}`
      },
      signal: AbortSignal.timeout(15000)
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("Daraja authentication failed");
  }

  return data.access_token;
}

function getMpesaTimestamp() {
  // East Africa Time (UTC+3)
  return new Date(Date.now() + 3 * 60 * 60 * 1000)
    .toISOString()
    .replace(/[-T:.Z]/g, "")
    .slice(0, 14);
}

async function initiateMpesaStkPush({
  phoneNumber,
  amount,
  accountReference
}) {
  if (!MPESA_PASSKEY || !MPESA_SHORTCODE || !MPESA_CALLBACK_URL) {
    throw new Error("Daraja STK Push configuration is incomplete");
  }

  if (!Number.isSafeInteger(amount) || amount < 1) {
    throw new Error("Amount must be a positive whole number");
  }

 if (!/^254[17]\d{8}$/.test(phoneNumber)) {
    throw new Error("Phone number must use format 2547XXXXXXXX");
  }

  if (!MPESA_CALLBACK_URL.startsWith("https://")) {
    throw new Error("An HTTPS callback URL is required");
  }

  const timestamp = getMpesaTimestamp();

  const password = Buffer.from(
    `${MPESA_SHORTCODE}${MPESA_PASSKEY}${timestamp}`
  ).toString("base64");

  const accessToken = await getMpesaAccessToken();

  const response = await fetch(
    `${MPESA_BASE_URL}/mpesa/stkpush/v1/processrequest`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        BusinessShortCode: MPESA_SHORTCODE,
        Password: password,
        Timestamp: timestamp,
        TransactionType: "CustomerPayBillOnline",
        Amount: amount,
        PartyA: phoneNumber,
        PartyB: MPESA_SHORTCODE,
        PhoneNumber: phoneNumber,
        CallBackURL: MPESA_CALLBACK_URL,
        AccountReference: accountReference,
        TransactionDesc: "Property pay"
      }),
      signal: AbortSignal.timeout(20000)
    }
  );

  const data = await response.json();

    if (
    !response.ok ||
    String(data.ResponseCode) !== "0" ||
    !data.MerchantRequestID ||
    !data.CheckoutRequestID
  ) {
    console.error("Daraja STK request failed:", {
      status: response.status,
      errorCode: data.errorCode
    });

    throw new Error("Daraja did not accept the STK Push request");
  }

  return data;
}

async function queryMpesaStkStatus(checkoutRequestId) {
  if (!checkoutRequestId || !MPESA_PASSKEY || !MPESA_SHORTCODE) {
    throw new Error("STK Query configuration is incomplete");
  }

  const timestamp = getMpesaTimestamp();

  const password = Buffer.from(
    `${MPESA_SHORTCODE}${MPESA_PASSKEY}${timestamp}`
  ).toString("base64");

  const accessToken = await getMpesaAccessToken();

  const response = await fetch(
    `${MPESA_BASE_URL}/mpesa/stkpushquery/v1/query`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        BusinessShortCode: MPESA_SHORTCODE,
        Password: password,
        Timestamp: timestamp,
        CheckoutRequestID: checkoutRequestId
      }),
      signal: AbortSignal.timeout(15000)
    }
  );

  const data = await response.json();

  if (!response.ok) {
    console.error("Daraja STK Query HTTP error:", response.status);
    throw new Error("Unable to verify STK transaction with Daraja");
  }

  return data;
}

function requireAdmin(req, res, next) {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  const expiresAt = adminSessions.get(token);

  if (!token || !expiresAt || expiresAt < Date.now()) {
    adminSessions.delete(token);
    return res.status(401).json({
      status: "error",
      message: "Admin login required"
    });
  }

  next();
}

function requireLandlord(req, res, next) {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  const session = landlordSessions.get(token);

  if (!token || !session || session.expiresAt < Date.now()) {
    landlordSessions.delete(token);

    return res.status(401).json({
      status: "error",
      message: "Landlord login required"
    });
  }

req.landlordId = session.landlordId;

if (WORKSPACE_AUTH_ENABLED) {
  if (!session.workspaceId || !session.workspaceRole) {
    return res.status(403).json({
      status: "error",
      message: "Landlord workspace access is not configured"
    });
  }

  req.workspaceId = session.workspaceId;
  req.workspaceRole = session.workspaceRole;
}

next();
}

function requireTenant(req, res, next) {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  const session = tenantSessions.get(token);

  if (!token || !session || session.expiresAt < Date.now()) {
    tenantSessions.delete(token);

    return res.status(401).json({
      status: "error",
      message: "Tenant login required"
    });
  }

  req.tenantId = session.tenantId;
  next();
}

function requireSuperAdmin(req, res, next) {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  const expiresAt = superAdminSessions.get(token);

  if (!token || !expiresAt || expiresAt < Date.now()) {
    superAdminSessions.delete(token);

    return res.status(401).json({
      status: "error",
      message: "Super Admin login required"
    });
  }
  req.superAdmin = { role: "super_admin" };
  next();
}

app.post(
  "/api/admin/mpesa/stk-push",
  requireAdmin,
  async (req, res) => {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const { dealId, phoneNumber } = req.body || {};
    const amount = Number(req.body?.amount);

    if (!ObjectId.isValid(dealId || "")) {
      return res.status(400).json({
        status: "error",
        message: "A valid property deal ID is required"
      });
    }

    if (
      !Number.isSafeInteger(amount) ||
      amount < 1 ||
      amount > 150000
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid whole-number amount"
      });
    }

    if (
      typeof phoneNumber !== "string" ||
      !/^254[17]\d{8}$/.test(phoneNumber)
    ) {
      return res.status(400).json({
        status: "error",
        message: "Use phone format 2547XXXXXXXX or 2541XXXXXXXX"
      });
    }

    if (MPESA_ENVIRONMENT !== "sandbox") {
      return res.status(400).json({
        status: "error",
        message: "This test endpoint is restricted to the sandbox"
      });
    }

    let pendingId;

    try {
      const deals = db.collection("financial_deals");
      const deal = await deals.findOne({
        _id: new ObjectId(dealId)
      });

      if (!deal) {
        return res.status(404).json({
          status: "error",
          message: "Property deal not found"
        });
      }

      if (deal.transactionType !== "resale") {
        return res.status(400).json({
          status: "error",
          message: "Sandbox test requires an existing resale deal"
        });
      }

      const allowedTotal = Number(deal.transactionAmount) || 0;
      const recordedTotal = Number(deal.resaleReceivedTotal) || 0;
      const legacyReceived = Number(deal.paymentReceived) || 0;
      const remaining = allowedTotal - recordedTotal - legacyReceived;

      if (amount > remaining) {
        return res.status(400).json({
          status: "error",
          message: "Amount exceeds the remaining resale balance",
          remaining: Math.max(0, remaining)
        });
      }

      // This record tracks the request only. It is NOT a payment.
      const pending = {
        dealId: new ObjectId(dealId),
        purpose: "resale_receipt",
        direction: "received",
        amount,
        phoneNumber,
        status: "initiating",
        createdAt: new Date(),
        updatedAt: new Date()
      };

      const saved = await db
        .collection("mpesa_stk_requests")
        .insertOne(pending);

      pendingId = saved.insertedId;

      const stk = await initiateMpesaStkPush({
        phoneNumber,
        amount,
        accountReference: `HPS${String(pendingId).slice(-8)}`
      });

      await db.collection("mpesa_stk_requests").updateOne(
        { _id: pendingId, status: "initiating" },
        {
          $set: {
            status: "pending",
            merchantRequestId: stk.MerchantRequestID,
            checkoutRequestId: stk.CheckoutRequestID,
            responseCode: stk.ResponseCode,
            updatedAt: new Date()
          }
        }
      );


      const earlyEvent = await db
        .collection("mpesa_callback_events")
        .findOne({
          checkoutRequestId: String(stk.CheckoutRequestID),
          status: "unmatched"
        });

      if (earlyEvent?.callback?.Body?.stkCallback) {
        const earlyCallback = earlyEvent.callback.Body.stkCallback;

        if (
          String(earlyCallback.CheckoutRequestID) ===
          String(stk.CheckoutRequestID)
        ) {
          const attached = await db
            .collection("mpesa_stk_requests")
            .updateOne(
              {
                _id: pendingId,
                checkoutRequestId: String(stk.CheckoutRequestID),
                status: "pending"
              },
              {
                $set: {
                  status: "verification_required",
                  callbackData: earlyCallback,
                  callbackReceivedAt:
                    earlyEvent.receivedAt || new Date(),
                  updatedAt: new Date()
                }
              }
            );

          if (attached.modifiedCount === 1) {
            await db
              .collection("mpesa_callback_events")
              .updateOne(
                {
                  _id: earlyEvent._id,
                  status: "unmatched"
                },
                {
                  $set: {
                    status: "attached",
                    attachedAt: new Date()
                  }
                }
              );
          }
        }
      }

      return res.status(202).json({
        status: "ok",
        message: "STK Push request accepted; awaiting payment result",
        requestId: pendingId,
        checkoutRequestId: stk.CheckoutRequestID
      });
    } catch (error) {
      console.error("STK Push initiation failed:", error.message);

      if (pendingId) {
        await db.collection("mpesa_stk_requests").updateOne(
          { _id: pendingId, status: "initiating" },
          {
            $set: {
              status: "initiation_error",
              updatedAt: new Date()
            }
          }
        ).catch(() => {});
      }

      return res.status(502).json({
        status: "error",
        message: "Unable to initiate STK Push; check server logs"
      });
    }
  }
);


app.post(
  "/api/tenant/mpesa/stk-push",
  requireTenant,
  async (req, res) => {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const { ObjectId } = require("mongodb");
    const { invoiceId, phoneNumber } = req.body || {};
    const amount = Number(req.body?.amount);

    if (!ObjectId.isValid(String(req.tenantId))) {
      return res.status(401).json({
        status: "error",
        message: "Invalid tenant session"
      });
    }

    if (!ObjectId.isValid(invoiceId || "")) {
      return res.status(400).json({
        status: "error",
        message: "A valid rent invoice ID is required"
      });
    }

    if (
      !Number.isSafeInteger(amount) ||
      amount < 1 ||
      amount > 150000
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid whole-number amount"
      });
    }

    if (
      typeof phoneNumber !== "string" ||
      !/^254[17]\d{8}$/.test(phoneNumber)
    ) {
      return res.status(400).json({
        status: "error",
        message: "Use phone format 2547XXXXXXXX or 2541XXXXXXXX"
      });
    }

    if (MPESA_ENVIRONMENT !== "sandbox") {
      return res.status(400).json({
        status: "error",
        message: "This test endpoint is restricted to the sandbox"
      });
    }

    let pendingId;

    try {
      const tenantId = new ObjectId(String(req.tenantId));

      const invoice = await db.collection("rentInvoices").findOne({
        _id: new ObjectId(invoiceId),
        tenantId
      });

      if (!invoice) {
        return res.status(404).json({
          status: "error",
          message: "Rent invoice not found"
        });
      }

      const balance = Number(invoice.balance);

      if (!Number.isFinite(balance) || balance <= 0) {
        return res.status(400).json({
          status: "error",
          message: "This invoice has no outstanding balance"
        });
      }

      if (amount > balance) {
        return res.status(400).json({
          status: "error",
          message: "Payment exceeds the outstanding rent balance",
          remaining: balance
        });
      }

      const pending = {
        invoiceId: invoice._id,
        tenantId: invoice.tenantId,
        landlordId: invoice.landlordId,
        propertyId: invoice.propertyId,
        invoiceNumber: invoice.invoiceNumber,
        purpose: "tenant_rent",
        direction: "received",
        amount,
        phoneNumber,
        status: "initiating",
        createdAt: new Date(),
        updatedAt: new Date()
      };

      const saved = await db
        .collection("mpesa_stk_requests")
        .insertOne(pending);

      pendingId = saved.insertedId;

      const stk = await initiateMpesaStkPush({
        phoneNumber,
        amount,
        accountReference: `HPSR${String(pendingId).slice(-8)}`
      });

      await db.collection("mpesa_stk_requests").updateOne(
        { _id: pendingId, status: "initiating" },
        {
          $set: {
            status: "pending",
            merchantRequestId: stk.MerchantRequestID,
            checkoutRequestId: stk.CheckoutRequestID,
            responseCode: stk.ResponseCode,
            updatedAt: new Date()
          }
        }
      );

      const earlyEvent = await db
        .collection("mpesa_callback_events")
        .findOne({
          checkoutRequestId: String(stk.CheckoutRequestID),
          status: "unmatched"
        });

      if (earlyEvent?.callback?.Body?.stkCallback) {
        const earlyCallback = earlyEvent.callback.Body.stkCallback;

        if (
          String(earlyCallback.CheckoutRequestID) ===
          String(stk.CheckoutRequestID)
        ) {
          const attached = await db
            .collection("mpesa_stk_requests")
            .updateOne(
              {
                _id: pendingId,
                checkoutRequestId: String(stk.CheckoutRequestID),
                status: "pending"
              },
              {
                $set: {
                  status: "verification_required",
                  callbackData: earlyCallback,
                  callbackReceivedAt:
                    earlyEvent.receivedAt || new Date(),
                  updatedAt: new Date()
                }
              }
            );

          if (attached.modifiedCount === 1) {
            await db.collection("mpesa_callback_events").updateOne(
              {
                _id: earlyEvent._id,
                status: "unmatched"
              },
              {
                $set: {
                  status: "attached",
                  attachedAt: new Date()
                }
              }
            );
          }
        }
      }

      return res.status(202).json({
        status: "ok",
        message: "Rent STK Push accepted; awaiting payment result",
        requestId: pendingId,
        checkoutRequestId: stk.CheckoutRequestID
      });

    } catch (error) {
      console.error("Tenant rent STK Push failed:", error.message);

      if (pendingId) {
        await db.collection("mpesa_stk_requests").updateOne(
          { _id: pendingId, status: "initiating" },
          {
            $set: {
              status: "initiation_error",
              updatedAt: new Date()
            }
          }
        ).catch(() => {});
      }

      return res.status(502).json({
        status: "error",
        message: "Unable to initiate rent STK Push; check server logs"
      });
    }
  }
);

app.get(
  "/api/tenant/mpesa/stk-status/:requestId",
  requireTenant,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const { ObjectId } = require("mongodb");
      const requestId = req.params.requestId;

      if (!ObjectId.isValid(requestId)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid payment request ID"
        });
      }

      const request = await db
        .collection("mpesa_stk_requests")
        .findOne(
          {
            _id: new ObjectId(requestId),
            tenantId: new ObjectId(String(req.tenantId)),
            purpose: "tenant_rent"
          },
          {
            projection: {
              amount: 1,
              status: 1,
              invoiceNumber: 1,
              mpesaReceiptNumber: 1,
              resultDescription: 1,
              createdAt: 1,
              updatedAt: 1
            }
          }
        );

      if (!request) {
        return res.status(404).json({
          status: "error",
          message: "Payment request not found"
        });
      }

      return res.json({
        status: "ok",
        payment: {
          requestId: request._id,
          amount: request.amount,
          paymentStatus: request.status,
          invoiceNumber: request.invoiceNumber || "",
          receiptNumber: request.mpesaReceiptNumber || "",
          message: request.resultDescription || "",
          createdAt: request.createdAt,
          updatedAt: request.updatedAt
        }
      });

    } catch (error) {
      console.error("Tenant M-Pesa status check failed:", error.message);

      return res.status(500).json({
        status: "error",
        message: "Unable to check payment status"
      });
    }
  }
);



app.get("/", (req, res) => {
  res.json({
    message: "HALWEK Property Solutions API",
    status: "running"
  });
});
app.get("/property.html", (req, res) => {
  res.sendFile(path.join(__dirname, "property.html"));
});
app.get("/admin.html", (req, res) => {
  res.sendFile(path.join(__dirname, "admin.html"));
});

app.post("/api/admin/login", async (req, res) => {
  const password = req.body?.password;
  const adminPassword = process.env.ADMIN_PASSWORD;

  if (!adminPassword) {
    return res.status(503).json({
      status: "error",
      message: "Admin login is not configured"
    });
  }

  if (!db) {
    return res.status(503).json({
      status: "error",
      message: "Login service temporarily unavailable"
    });
  }

  const secret =
    process.env.LOGIN_RATE_LIMIT_SECRET || adminPassword;

  const clientKey = getLoginClientKey(req, secret);
  const attempts = db.collection(LOGIN_ATTEMPTS_COLLECTION);
  const now = new Date();

  try {
    // Reject requests while this client is locked.
    const activeLock = await attempts.findOne({
      _id: clientKey,
      lockedUntil: { $gt: now }
    });

    if (activeLock) {
      return res.status(429).json({
        status: "error",
        message: "Too many failed login attempts. Try again in 15 minutes."
      });
    }

    if (
      typeof password !== "string" ||
      !safeCompare(password, adminPassword)
    ) {
     
const windowExpired = {
  $or: [
    {
      $eq: [
        { $type: "$windowStartedAt" },
        "missing"
      ]
    },
    {
      $lte: [
        "$windowStartedAt",
        new Date(now.getTime() - LOGIN_WINDOW_MS)
      ]
    },
    {
      $and: [
        {
          $gte: [
            { $ifNull: ["$count", 0] },
            MAX_LOGIN_ATTEMPTS
          ]
        },
        {
          $lte: [
            { $ifNull: ["$lockedUntil", new Date(0)] },
            now
          ]
        }
      ]
    }
  ]
};

      const nextCount = {
        $add: [{ $ifNull: ["$count", 0] }, 1]
      };

      await attempts.findOneAndUpdate(
        { _id: clientKey },
        [
          {
            $set: {
              count: {
                $cond: [windowExpired, 1, nextCount]
              },
              windowStartedAt: {
                $cond: [
                  windowExpired,
                  now,
                  "$windowStartedAt"
                ]
              },
              lockedUntil: {
                $cond: [
                  windowExpired,
                  new Date(0),
                  {
                    $cond: [
                      { $gte: [nextCount, MAX_LOGIN_ATTEMPTS] },
                      new Date(now.getTime() + LOGIN_LOCKOUT_MS),
                      { $ifNull: ["$lockedUntil", new Date(0)] }
                    ]
                  }
                ]
              },
              expiresAt: {
                $cond: [
                  windowExpired,
                  new Date(now.getTime() + LOGIN_WINDOW_MS),
                  {
                    $cond: [
                      { $gte: [nextCount, MAX_LOGIN_ATTEMPTS] },
                      new Date(now.getTime() + LOGIN_LOCKOUT_MS),
                      "$expiresAt"
                    ]
                  }
                ]
              }
            }
          }
        ],
        { upsert: true }
      );

      return res.status(401).json({
        status: "error",
        message: "Invalid admin password"
      });
    }

    // Successful login clears this client's failed attempts.
    await attempts.deleteOne({ _id: clientKey });

    const token = crypto.randomBytes(32).toString("hex");

    adminSessions.set(
      token,
      Date.now() + SESSION_DURATION
    );

    return res.json({
      status: "ok",
      token,
      expiresIn: SESSION_DURATION
    });
  } catch (error) {
    console.error("Admin login error:", error);

    return res.status(503).json({
      status: "error",
      message: "Login service temporarily unavailable"
    });
  }
});

app.post("/api/super-admin/login", async (req, res) => {
  const password = req.body?.password;
  const superAdminPassword = process.env.SUPER_ADMIN_PASSWORD;

  if (!superAdminPassword) {
    return res.status(503).json({
      status: "error",
      message: "Super Admin login is not configured"
    });
  }

  if (
    typeof password !== "string" ||
    !safeCompare(password, superAdminPassword)
  ) {
    return res.status(401).json({
      status: "error",
      message: "Invalid Super Admin password"
    });
  }

  const token = crypto.randomBytes(32).toString("hex");

  superAdminSessions.set(
    token,
    Date.now() + SESSION_DURATION
  );

  return res.json({
    status: "ok",
    token,
    expiresIn: SESSION_DURATION
  });
});

app.post("/api/tenant/activate", async (req, res) => {
  try {
    const invitationToken = req.body?.token;
    const password = req.body?.password;

    if (
      typeof invitationToken !== "string" ||
      !/^[a-f0-9]{64}$/i.test(invitationToken)
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid invitation link"
      });
    }

    if (
      typeof password !== "string" ||
      password.length < 10 ||
      password.length > 128
    ) {
      return res.status(400).json({
        status: "error",
        message: "Password must contain 10 to 128 characters"
      });
    }

    const invitationTokenHash = crypto
      .createHash("sha256")
      .update(invitationToken)
      .digest("hex");

    const tenant = await db.collection("tenants").findOne({
      portalInvitationTokenHash: invitationTokenHash,
      portalInvitationExpiresAt: { $gt: new Date() },
      portalAccountStatus: "invited",
      status: "active"
    });

    if (!tenant) {
      return res.status(400).json({
        status: "error",
        message: "Invitation is invalid, expired or already used"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await db.collection("tenants").updateOne(
      {
        _id: tenant._id,
        portalInvitationTokenHash: invitationTokenHash,
        portalInvitationExpiresAt: { $gt: new Date() },
        portalAccountStatus: "invited",
        status: "active"
      },
      {
        $set: {
          portalPasswordHash: passwordHash,
          portalAccountStatus: "active",
          portalActivatedAt: new Date(),
          updatedAt: new Date()
        },
        $unset: {
          portalInvitationTokenHash: "",
          portalInvitationExpiresAt: ""
        }
      }
    );

    if (result.modifiedCount !== 1) {
      return res.status(409).json({
        status: "error",
        message: "Invitation has already been used or expired"
      });
    }

    return res.json({
      status: "ok",
      message: "Tenant portal account activated successfully"
    });

  } catch (error) {
    console.error("Tenant activation error:", error);

    return res.status(500).json({
      status: "error",
      message: "Unable to activate tenant account"
    });
  }
});
app.post("/api/tenant/login", async (req, res) => {
  try {
    // The login form sends the email or phone in the "email" field.
    const identifier = String(
      req.body?.email || req.body?.identifier || ""
    ).trim();

    const password = req.body?.password;

    if (
      !identifier ||
      typeof password !== "string" ||
      !password
    ) {
      return res.status(400).json({
        status: "error",
        message: "Email or phone number and password are required"
      });
    }

    let tenant = null;

    if (identifier.includes("@")) {
      // Existing email login remains supported.
      const email = identifier.toLowerCase();

      tenant = await db.collection("tenants").findOne({
        email,
        portalAccountStatus: "active",
        status: { $in: ["active", "ended"] }
      });

    } else {
      // Convert the supplied Kenyan phone number to standard format.
      const normalizedPhone = normalizeKenyanPhone(identifier);

      if (!normalizedPhone) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid email address or Kenyan phone number"
        });
      }

      // Support common stored formats: 0712..., 254712..., +254712...
      const internationalDigits = normalizedPhone.replace(/\D/g, "");
      const localDigits = "0" + internationalDigits.slice(3);

      const phonePatterns = [
        internationalDigits,
        localDigits
      ].map(digits =>
        digits.split("").join("[\\s().-]*")
      );

      const phoneRegex = new RegExp(
        "^\\s*\\+?[\\s().-]*(?:" +
        phonePatterns.join("|") +
        ")[\\s().-]*$"
      );

      const matches = await db.collection("tenants")
        .find({
          phone: { $regex: phoneRegex },
          portalAccountStatus: "active",
          status: { $in: ["active", "ended"] }
        })
        .toArray();

      // Do not guess when multiple tenant accounts share a number.
      if (matches.length > 1) {
        return res.status(409).json({
          status: "error",
          message:
            "This phone number is registered to multiple tenant accounts. Please contact your landlord."
        });
      }

      tenant = matches[0] || null;
    }

    // Existing password verification is preserved.
    if (
      !tenant ||
      !tenant.portalPasswordHash ||
      !(await bcrypt.compare(password, tenant.portalPasswordHash))
    ) {
      return res.status(401).json({
        status: "error",
        message: "Invalid email or phone number and password"
      });
    }

    // Existing session creation is preserved.
    const token = crypto.randomBytes(32).toString("hex");

    tenantSessions.set(token, {
      tenantId: tenant._id.toString(),
      expiresAt: Date.now() + SESSION_DURATION
    });

    return res.json({
      status: "ok",
      message: "Tenant login successful",
      token,
      expiresIn: SESSION_DURATION,
      tenant: {
        id: tenant._id,
        name: tenant.name,
        email: tenant.email || "",
        phone: tenant.phone || ""
      }
    });

  } catch (error) {
    console.error("Tenant login error:", error);

    return res.status(500).json({
      status: "error",
      message: "Unable to log in"
    });
  }
});
app.get(
  "/api/tenant/profile",
  requireTenant,
  async (req, res) => {
    try {
      const tenant = await db.collection("tenants").findOne({
        _id: new ObjectId(req.tenantId),
        status: { $in: ["active", "ended"] },
        portalAccountStatus: "active"
      });

      if (!tenant) {
        return res.status(404).json({
          status: "error",
          message: "Tenant account not found"
        });
      }

      const property = await db.collection("properties").findOne({
        _id: tenant.propertyId
      });

      const landlord = tenant.landlordId
        ? await db.collection("landlords").findOne({
            _id: tenant.landlordId
          })
        : null;

      return res.json({
        status: "ok",
        tenant: {
          id: tenant._id,
          name: tenant.name,
          email: tenant.email,
          phone: tenant.phone,
          unitNumber: tenant.unitNumber,
          monthlyRent: tenant.monthlyRent,
          deposit: tenant.deposit,
          tenancyStartDate: tenant.tenancyStartDate,
          tenancyEndDate: tenant.tenancyEndDate,
          status: tenant.status
        },
        property: property
          ? {
              id: property._id,
              title: property.title,
              location: property.location
            }
          : null,
        landlord: landlord
          ? {
              name: landlord.name,
              email: landlord.email
            }
          : null
      });

    } catch (error) {
      console.error("Tenant profile error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load tenant profile"
      });
    }
  }
);


app.get(
  "/api/tenant/rent-account",
  requireTenant,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const { ObjectId } = require("mongodb");

      if (!ObjectId.isValid(String(req.tenantId))) {
        return res.status(401).json({
          status: "error",
          message: "Invalid tenant session"
        });
      }

      const tenantId = new ObjectId(String(req.tenantId));

      const invoices = await db.collection("rentInvoices")
  .find({ tenantId })
  .sort({ billingYear: -1, billingMonth: -1, createdAt: -1 })
  .limit(100)
  .project({
    _id: 1,
    invoiceNumber: 1,
    billingPeriod: 1,
    amountDue: 1,
    amountPaid: 1,
    balance: 1,
    paymentStatus: 1,
    dueDate: 1,
    createdAt: 1
  })
  .toArray();

      const invoiceIds = invoices.map(invoice => invoice._id);

      const payments = invoiceIds.length
        ? await db.collection("rentPayments")
            .find({ invoiceId: { $in: invoiceIds } })
            .sort({ paymentDate: -1, createdAt: -1 })
            .project({
              invoiceId: 1,
              amount: 1,
              paymentDate: 1,
              paymentMethod: 1,
              paymentReference: 1,
              notes: 1,
              createdAt: 1
            })
            .toArray()
        : [];

      const totalAmountDue = invoices.reduce(
        (total, invoice) => total + (Number(invoice.amountDue) || 0),
        0
      );

      const totalAmountPaid = invoices.reduce(
        (total, invoice) => total + (Number(invoice.amountPaid) || 0),
        0
      );

      const totalBalance = invoices.reduce(
        (total, invoice) => total + (Number(invoice.balance) || 0),
        0
      );

      return res.json({
        status: "ok",
        summary: {
          totalAmountDue,
          totalAmountPaid,
          totalBalance
        },
        invoiceCount: invoices.length,
        invoices,
        paymentCount: payments.length,
        payments
      });

    } catch (error) {
      console.error("Load tenant rent account error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load rent account"
      });
    }
  }
);

app.post("/api/landlord/login", async (req, res) => {
  try {
    const email = req.body?.email?.trim().toLowerCase();
    const password = req.body?.password;

    if (
      typeof email !== "string" ||
      typeof password !== "string" ||
      !email ||
      !password
    ) {
      return res.status(400).json({
        status: "error",
        message: "Email and password are required"
      });
    }

    const landlord = await db.collection("landlords").findOne({
      email,
      status: "active"
    });

    if (
      !landlord ||
      !landlord.passwordHash ||
      !(await bcrypt.compare(password, landlord.passwordHash))
    ) {
      return res.status(401).json({
        status: "error",
        message: "Invalid email or password"
      });
    }
let workspaceContext = null;

if (WORKSPACE_AUTH_ENABLED) {
  workspaceContext = await resolveLandlordWorkspace(
    db,
    landlord
  );

  if (!workspaceContext) {
    return res.status(403).json({
      status: "error",
      message: "Active landlord workspace access is required"
    });
  }
}
    const token = crypto.randomBytes(32).toString("hex");

    landlordSessions.set(token, {
  landlordId: landlord._id.toString(),
  ...(workspaceContext
    ? {
        workspaceId: workspaceContext.workspaceId,
        workspaceRole: workspaceContext.role
      }
    : {}),
  expiresAt: Date.now() + SESSION_DURATION
});

    return res.json({
      status: "ok",
      message: "Landlord login successful",
      token,
      expiresIn: SESSION_DURATION,
      landlord: {
        id: landlord._id,
        name: landlord.name,
        email: landlord.email
      }
    });
  } catch (error) {
    console.error("Landlord login error:", error);

    return res.status(500).json({
      status: "error",
      message: "Unable to log in"
    });
  }
});

app.get(
  "/api/landlord/properties",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const landlordObjectId = new ObjectId(req.landlordId);

      const properties = await db.collection("properties")
        .find(
  getLandlordPropertyFilter(
  WORKSPACE_AUTH_ENABLED,
  WORKSPACE_AUTH_ENABLED
    ? new ObjectId(req.workspaceId)
    : null,
  landlordObjectId
),
  {
            projection: {
              title: 1,
              description: 1,
              location: 1,
              price: 1,
              pricePeriod: 1,
              propertyType: 1,
              bedrooms: 1,
              bathrooms: 1,
              images: 1,
              status: 1,
              listingType: 1,
              listingPurpose: 1,
              landSize: 1,
              landUnit: 1,
              landUse: 1,
              titleDeed: 1,
              rentalArrangement: 1,
              totalRentalUnits: 1,
              availableRentalUnits: 1,
              nightlyRate: 1,
              maxGuests: 1,
              minimumNights: 1,
              checkInTime: 1,
              checkOutTime: 1,
              guestCapacity: 1,
              stayAmenities: 1,
              checkInInfo: 1,
              createdAt: 1
            }
          }
        )
        .sort({ createdAt: -1 })
        .toArray();

      return res.json({
        status: "ok",
        count: properties.length,
        properties
      });
    } catch (error) {
      console.error("Landlord properties error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load assigned properties"
      });
    }
  }
);

app.get(
  "/api/landlord/tenants",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const landlordObjectId = new ObjectId(req.landlordId);

      const landlordProperties = await db.collection("properties")
        .find(
          { landlordId: landlordObjectId },
          { projection: { _id: 1, title: 1 } }
        )
        .toArray();

      const propertyIds = landlordProperties.map(
        property => property._id
      );

      if (propertyIds.length === 0) {
        return res.json({
          status: "ok",
          count: 0,
          tenants: []
        });
      }

      const tenants = await db.collection("tenants")
        .find({
          propertyId: { $in: propertyIds }
        })
        .sort({ createdAt: -1 })
        .toArray();

      const propertyMap = new Map(
        landlordProperties.map(property => [
          property._id.toString(),
          property.title
        ])
      );

      const safeTenants = tenants.map(tenant => ({
        identificationType: tenant.identificationType || "",
identificationNumber: tenant.identificationNumber || "",
        id: tenant._id,
        name: tenant.name,
        email: tenant.email || "",
        phone: tenant.phone || "",
        propertyId: tenant.propertyId,
        propertyTitle:
          propertyMap.get(tenant.propertyId.toString()) || "",
        unitNumber: tenant.unitNumber || "",
        monthlyRent: tenant.monthlyRent || 0,
        deposit: tenant.deposit || 0,
        tenancyStartDate: tenant.tenancyStartDate || null,
        tenancyEndDate: tenant.tenancyEndDate || null,
        status: tenant.status || "active",

// Tenant Portal account information
portalAccountStatus: tenant.portalAccountStatus ||
  (tenant.portalActivatedAt ? "active" : "not_activated"),
portalActivatedAt: tenant.portalActivatedAt || null,
portalInvitationExpiresAt: tenant.portalInvitationExpiresAt || null,

createdAt: tenant.createdAt
      }));

      return res.json({
        status: "ok",
        count: safeTenants.length,
        tenants: safeTenants
      });

    } catch (error) {
      console.error("Load landlord tenants error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load tenants"
      });
    }
  }
);
app.get(
  "/api/landlord/tenant-removal-requests",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const landlordObjectId = new ObjectId(req.landlordId);

      const requests = await db.collection("tenantRemovalRequests")
        .aggregate([
          {
            $match: {
              landlordId: landlordObjectId
            }
          },
          {
            $lookup: {
              from: "tenants",
              localField: "tenantId",
              foreignField: "_id",
              as: "tenant"
            }
          },
          {
            $unwind: {
              path: "$tenant",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "properties",
              localField: "propertyId",
              foreignField: "_id",
              as: "property"
            }
          },
          {
            $unwind: {
              path: "$property",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              tenantId: 1,
              propertyId: 1,
              reason: 1,
              proposedEndDate: 1,
              status: 1,
              rejectionReason: 1,
              createdAt: 1,
              reviewedAt: 1,
              "tenant.name": 1,
              "tenant.unitNumber": 1,
              "property.title": 1
            }
          },
          {
            $sort: {
              createdAt: -1
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: requests.length,
        requests
      });

    } catch (error) {
      console.error("Load landlord removal requests error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load tenant removal requests"
      });
    }
  }
);

app.post(
  "/api/landlord/tenants",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const {
        propertyId,
        name,
        email,
        phone,
        unitNumber,
        monthlyRent,
        deposit,
        tenancyStartDate,
        identificationType,
        identificationNumber
      } = req.body || {};

      if (!ObjectId.isValid(propertyId)) {
        return res.status(400).json({
          status: "error",
          message: "A valid property ID is required"
        });
      }

      if (
        typeof name !== "string" ||
        !name.trim() ||
        typeof phone !== "string" ||
        !phone.trim()
      ) {
        return res.status(400).json({
          status: "error",
          message: "Tenant name and phone number are required"
        });
      }

      if (!["national_id", "passport"].includes(identificationType)) {
        return res.status(400).json({
          status: "error",
          message: "Select National ID or Passport"
        });
      }

      if (
        typeof identificationNumber !== "string" ||
        !identificationNumber.trim()
      ) {
        return res.status(400).json({
          status: "error",
          message: "Identification number is required"
        });
      }

      const normalizedId = identificationNumber
        .trim()
        .toUpperCase();

      const existingIdentification = await db.collection("tenants")
        .findOne({
          identificationType,
          identificationNumber: normalizedId
        });

      if (existingIdentification) {
        return res.status(409).json({
          status: "error",
          message: "This identification number is already registered"
        });
      }

      const rent = Number(monthlyRent);
      const securityDeposit = Number(deposit);

      if (
        !Number.isFinite(rent) ||
        rent <= 0 ||
        !Number.isFinite(securityDeposit) ||
        securityDeposit < 0
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid monthly rent and deposit"
        });
      }

      const startDate = tenancyStartDate
        ? new Date(tenancyStartDate)
        : new Date();

      if (Number.isNaN(startDate.getTime())) {
        return res.status(400).json({
          status: "error",
          message: "Invalid tenancy start date"
        });
      }

      const landlordObjectId = new ObjectId(req.landlordId);
      const propertyObjectId = new ObjectId(propertyId);

      const property = await db.collection("properties").findOne({
        _id: propertyObjectId,
        landlordId: landlordObjectId
      });

      if (!property) {
        return res.status(403).json({
          status: "error",
          message: "This property is not assigned to your account"
        });
      }

      const tenant = {
        propertyId: propertyObjectId,
        landlordId: landlordObjectId,
        name: name.trim(),
        email: typeof email === "string"
          ? email.trim().toLowerCase()
          : "",
        phone: phone.trim(),
        identificationType,
        identificationNumber: normalizedId,
        unitNumber: typeof unitNumber === "string"
          ? unitNumber.trim()
          : "",
        monthlyRent: rent,
        deposit: securityDeposit,
        tenancyStartDate: startDate,
        tenancyEndDate: null,
        status: "active",
        createdAt: new Date(),
        updatedAt: new Date()
      };

      const result = await db.collection("tenants").insertOne(tenant);

      return res.status(201).json({
        status: "ok",
        message: "Tenant added successfully",
        tenant: {
          id: result.insertedId,
          name: tenant.name,
          phone: tenant.phone,
          propertyId: tenant.propertyId,
          monthlyRent: tenant.monthlyRent,
          status: tenant.status
        }
      });

    } catch (error) {
      console.error("Add landlord tenant error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to add tenant"
      });
    }
  }
);

app.patch(
  "/api/landlord/tenants/:tenantId",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const tenantId = req.params.tenantId;

      if (!ObjectId.isValid(tenantId)) {
        return res.status(400).json({
          status: "error",
          message: "A valid tenant ID is required"
        });
      }

     const allowedFields = [
  "name",
  "email",
  "phone",
  "unitNumber",
  "monthlyRent",
  "deposit",
  "identificationType",
  "identificationNumber"
];
      const updates = {};

      for (const field of allowedFields) {
        if (req.body?.[field] !== undefined) {
          updates[field] = req.body[field];
        }
      }
      if (
  updates.identificationType !== undefined ||
  updates.identificationNumber !== undefined
) {
  if (
    !["national_id", "passport"].includes(
      updates.identificationType
    ) ||
    typeof updates.identificationNumber !== "string" ||
    !updates.identificationNumber.trim()
  ) {
    return res.status(400).json({
      status: "error",
      message: "A valid identification type and number are required"
    });
  }

  updates.identificationNumber =
    updates.identificationNumber.trim().toUpperCase();

  const existingIdentification = await db.collection("tenants")
    .findOne({
      identificationType: updates.identificationType,
      identificationNumber: updates.identificationNumber,
      _id: { $ne: new ObjectId(tenantId) }
    });

  if (existingIdentification) {
    return res.status(409).json({
      status: "error",
      message: "This identification number is already registered"
    });
  }
}

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({
          status: "error",
          message: "No valid tenant details supplied"
        });
      }

      if (
        updates.name !== undefined &&
        (typeof updates.name !== "string" || !updates.name.trim())
      ) {
        return res.status(400).json({
          status: "error",
          message: "Tenant name cannot be empty"
        });
      }

      if (updates.email !== undefined) {
        if (typeof updates.email !== "string") {
          return res.status(400).json({
            status: "error",
            message: "Invalid email address"
          });
        }

        updates.email = updates.email.trim().toLowerCase();

        if (
          updates.email &&
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(updates.email)
        ) {
          return res.status(400).json({
            status: "error",
            message: "Invalid email address"
          });
        }
      }

      if (updates.phone !== undefined) {
        if (
          typeof updates.phone !== "string" ||
          !updates.phone.trim()
        ) {
          return res.status(400).json({
            status: "error",
            message: "A valid phone number is required"
          });
        }

        updates.phone = updates.phone.trim();
      }

      if (updates.name !== undefined) {
        updates.name = updates.name.trim();
      }

      if (updates.unitNumber !== undefined) {
        if (typeof updates.unitNumber !== "string") {
          return res.status(400).json({
            status: "error",
            message: "Invalid unit number"
          });
        }

        updates.unitNumber = updates.unitNumber.trim();
      }

      if (updates.monthlyRent !== undefined) {
        updates.monthlyRent = Number(updates.monthlyRent);

        if (
          !Number.isFinite(updates.monthlyRent) ||
          updates.monthlyRent <= 0
        ) {
          return res.status(400).json({
            status: "error",
            message: "Monthly rent must be greater than zero"
          });
        }
      }

      if (updates.deposit !== undefined) {
        updates.deposit = Number(updates.deposit);

        if (
          !Number.isFinite(updates.deposit) ||
          updates.deposit < 0
        ) {
          return res.status(400).json({
            status: "error",
            message: "Deposit cannot be negative"
          });
        }
      }

      const landlordObjectId = new ObjectId(req.landlordId);

      const result = await db.collection("tenants").updateOne(
        {
          _id: new ObjectId(tenantId),
          landlordId: landlordObjectId,
          status: "active"
        },
        {
          $set: {
            ...updates,
            updatedAt: new Date()
          }
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          status: "error",
          message: "Active tenant not found under your account"
        });
      }

      return res.json({
        status: "ok",
        message: "Tenant details updated successfully"
      });

    } catch (error) {
      console.error("Update tenant error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to update tenant details"
      });
    }
  }
);



app.post(
  "/api/landlord/tenants/:tenantId/invitation",
  requireLandlord,
  async (req, res) => {
    try {
      const tenantId = req.params.tenantId;

      if (!ObjectId.isValid(tenantId)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid tenant ID"
        });
      }

      const tenant = await db.collection("tenants").findOne({
        _id: new ObjectId(tenantId),
        status: "active"
      });

      if (!tenant) {
        return res.status(404).json({
          status: "error",
          message: "Active tenant not found"
        });
      }

      // Verify that the tenant's property belongs to this landlord.
      const property = await db.collection("properties").findOne({
        _id: tenant.propertyId,
        landlordId: new ObjectId(req.landlordId)
      });

      if (!property) {
        return res.status(403).json({
          status: "error",
          message: "This tenant is not under your account"
        });
      }

      const phoneNumber = normalizeKenyanPhone(tenant.phone);

      if (!phoneNumber) {
        return res.status(400).json({
          status: "error",
          message: "A valid Kenyan tenant phone number is required"
        });
      }

      if (tenant.portalActivatedAt) {
        return res.status(409).json({
          status: "error",
          message: "This tenant already has an activated portal account"
        });
      }

      const invitationToken = crypto.randomBytes(32).toString("hex");

      const invitationTokenHash = crypto
        .createHash("sha256")
        .update(invitationToken)
        .digest("hex");

      const now = new Date();
      const expiresAt = new Date(
        now.getTime() + 7 * 24 * 60 * 60 * 1000
      );

      const update = await db.collection("tenants").updateOne(
        {
          _id: tenant._id,
          status: "active",
          portalActivatedAt: { $exists: false }
        },
        {
          $set: {
            portalInvitationTokenHash: invitationTokenHash,
            portalInvitationExpiresAt: expiresAt,
            portalInvitationCreatedAt: now,
            portalAccountStatus: "invited",
            updatedAt: now
          }
        }
      );

      if (update.modifiedCount !== 1) {
        return res.status(409).json({
          status: "error",
          message: "Tenant invitation could not be saved"
        });
      }

      const invitationUrl =
        "https://zphelly71-coder.github.io/" +
        "Haven-Property-Solutions-/tenant.html?token=" +
        encodeURIComponent(invitationToken);

      const smsMessage =
        "Hello " + tenant.name +
        ". HALWEK Property Solutions invites you to activate your Tenant Portal. " +
        "Use this secure link within 7 days: " + invitationUrl;

      let smsSent = false;
      let smsMessageId = "";

      try {
        const smsResult = await sendTenantInvitationSMS(
          phoneNumber,
          smsMessage
        );

        smsSent = true;
        smsMessageId = smsResult.messageId;

      } catch (smsError) {
        console.error(
          "Tenant invitation SMS failed:",
          smsError.message
        );
      }

      return res.json({
        status: "ok",
        message: smsSent
          ? "Tenant invitation SMS accepted by Africa's Talking"
          : "Invitation created, but SMS could not be sent. Use the invitation link instead.",
        tenantName: tenant.name,
        tenantPhone: phoneNumber,
        expiresAt,
        smsSent,
        smsMessageId,
        invitationUrl
      });

    } catch (error) {
      console.error("Tenant invitation error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to generate tenant invitation"
      });
    }
  }
);

app.post(
  "/api/landlord/tenants/:tenantId/removal-request",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const tenantId = req.params.tenantId;
      const reason = req.body?.reason;
      const proposedEndDate = req.body?.proposedEndDate;

      if (!ObjectId.isValid(tenantId)) {
        return res.status(400).json({
          status: "error",
          message: "A valid tenant ID is required"
        });
      }

      if (
        typeof reason !== "string" ||
        !reason.trim() ||
        reason.trim().length < 5
      ) {
        return res.status(400).json({
          status: "error",
          message: "Please provide a valid removal reason"
        });
      }

      if (!proposedEndDate) {
        return res.status(400).json({
          status: "error",
          message: "A proposed tenancy end date is required"
        });
      }

      



      const landlordObjectId = new ObjectId(req.landlordId);
      const tenantObjectId = new ObjectId(tenantId);

      const tenant = await db.collection("tenants").findOne({
        _id: tenantObjectId,
        landlordId: landlordObjectId,
        status: "active"
      });

      if (!tenant) {
        return res.status(404).json({
          status: "error",
          message: "Active tenant not found under your account"
        });
      }
      const endDate = new Date(proposedEndDate);
const startDate = new Date(tenant.tenancyStartDate);

if (
  Number.isNaN(endDate.getTime()) ||
  Number.isNaN(startDate.getTime()) ||
  endDate < startDate
) {
  return res.status(400).json({
    status: "error",
    message: "The proposed end date cannot be earlier than the tenancy start date"
  });
}

      const existingRequest = await db.collection("tenantRemovalRequests")
        .findOne({
          tenantId: tenantObjectId,
          status: "pending"
        });

      if (existingRequest) {
        return res.status(409).json({
          status: "error",
          message: "A pending removal request already exists"
        });
      }

      const removalRequest = {
        tenantId: tenantObjectId,
        tenantStartDate: tenant.tenancyStartDate,
        landlordId: landlordObjectId,
        propertyId: tenant.propertyId,
        reason: reason.trim(),
        proposedEndDate: endDate,
        status: "pending",
        createdAt: new Date(),
        updatedAt: new Date()
      };

      const result = await db.collection("tenantRemovalRequests")
        .insertOne(removalRequest);

      return res.status(201).json({
        status: "ok",
        message: "Tenant removal request submitted for Super Admin approval",
        request: {
          id: result.insertedId,
          tenantId: tenantObjectId,
          status: "pending",
          proposedEndDate: endDate
        }
      });

    } catch (error) {
      console.error("Tenant removal request error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to submit tenant removal request"
      });
    }
  }
);

app.post(
  "/api/landlord/tenants/:tenantId/rent-increase-request",
  requireLandlord,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const tenantId = req.params.tenantId;
      const proposedRent = Number(req.body?.proposedRent);
      const reason = req.body?.reason;

      if (!ObjectId.isValid(tenantId)) {
        return res.status(400).json({
          status: "error",
          message: "A valid tenant ID is required"
        });
      }

      if (!Number.isFinite(proposedRent) || proposedRent <= 0) {
        return res.status(400).json({
          status: "error",
          message: "Proposed rent must be greater than zero"
        });
      }

      if (
        typeof reason !== "string" ||
        reason.trim().length < 5
      ) {
        return res.status(400).json({
          status: "error",
          message: "Please provide a valid reason"
        });
      }

      const landlordObjectId = new ObjectId(req.landlordId);
      const tenantObjectId = new ObjectId(tenantId);

      const tenant = await db.collection("tenants").findOne({
        _id: tenantObjectId,
        landlordId: landlordObjectId,
        status: "active"
      });

      if (!tenant) {
        return res.status(404).json({
          status: "error",
          message: "Active tenant not found under your account"
        });
      }

      const latestRentSchedule = await db.collection("rentSchedules")
  .findOne(
    {
      tenantId: tenantObjectId,
      landlordId: landlordObjectId,
      status: "approved"
    },
    {
      sort: {
        effectiveDate: -1,
        approvedAt: -1
      }
    }
  );

const currentRent = latestRentSchedule
  ? Number(latestRentSchedule.newRent)
  : Number(tenant.monthlyRent);

if (!Number.isFinite(currentRent) || currentRent <= 0) {
  return res.status(500).json({
    status: "error",
    message: "Unable to determine the tenant's current rent"
  });
}

if (proposedRent <= currentRent) {
  return res.status(400).json({
    status: "error",
    message: "Proposed rent must be higher than the latest approved rent"
  });
}

      const existingRequest = await db.collection("rentIncreaseRequests")
        .findOne({
          tenantId: tenantObjectId,
          status: "pending"
        });

      if (existingRequest) {
        return res.status(409).json({
          status: "error",
          message: "A pending rent increase request already exists"
        });
      }

      const request = {
        tenantId: tenantObjectId,
        landlordId: landlordObjectId,
        propertyId: tenant.propertyId,
        currentRent: currentRent,
        proposedRent,
        reason: reason.trim(),
        status: "pending",
        createdAt: new Date(),
        updatedAt: new Date()
      };

      const result = await db.collection("rentIncreaseRequests")
        .insertOne(request);

      return res.status(201).json({
        status: "ok",
        message: "Rent increase request submitted for Super Admin approval",
        request: {
          id: result.insertedId,
          tenantId: tenantObjectId,
          currentRent: request.currentRent,
          proposedRent: request.proposedRent,
          status: request.status
        }
      });

    } catch (error) {
      console.error("Rent increase request error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to submit rent increase request"
      });
    }
  }
);

app.get(
  "/api/super-admin/rent-increase-requests",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const requests = await db.collection("rentIncreaseRequests")
        .aggregate([
          {
            $match: {
              status: "pending"
            }
          },
          {
            $lookup: {
              from: "tenants",
              localField: "tenantId",
              foreignField: "_id",
              as: "tenant"
            }
          },
          {
            $unwind: {
              path: "$tenant",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "properties",
              localField: "propertyId",
              foreignField: "_id",
              as: "property"
            }
          },
          {
            $unwind: {
              path: "$property",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "landlords",
              localField: "landlordId",
              foreignField: "_id",
              as: "landlord"
            }
          },
          {
            $unwind: {
              path: "$landlord",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              tenantId: 1,
              landlordId: 1,
              propertyId: 1,
              currentRent: 1,
              proposedRent: 1,
              reason: 1,
              status: 1,
              createdAt: 1,
              "tenant.name": 1,
              "tenant.phone": 1,
              "tenant.unitNumber": 1,
              "property.title": 1,
              "property.location": 1,
              "landlord.name": 1,
              "landlord.email": 1
            }
          },
          {
            $sort: {
              createdAt: -1
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: requests.length,
        requests
      });

    } catch (error) {
      console.error("Load rent increase requests error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load rent increase requests"
      });
    }
  }
);

app.patch(
  "/api/super-admin/rent-increase-requests/:requestId",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const requestId = req.params.requestId;
      const decision = req.body?.decision;
      const effectiveDateInput = req.body?.effectiveDate;
      const rejectionReason = req.body?.rejectionReason;

      if (!ObjectId.isValid(requestId)) {
        return res.status(400).json({
          status: "error",
          message: "A valid request ID is required"
        });
      }

      if (!["approved", "rejected"].includes(decision)) {
        return res.status(400).json({
          status: "error",
          message: "Decision must be approved or rejected"
        });
      }

      if (
        decision === "rejected" &&
        (
          typeof rejectionReason !== "string" ||
          !rejectionReason.trim()
        )
      ) {
        return res.status(400).json({
          status: "error",
          message: "A rejection reason is required"
        });
      }

      let effectiveDate = null;

      if (decision === "approved") {
        if (!effectiveDateInput) {
          return res.status(400).json({
            status: "error",
            message: "An effective date is required"
          });
        }

        effectiveDate = new Date(effectiveDateInput);

        if (
          Number.isNaN(effectiveDate.getTime()) ||
          effectiveDate <= new Date()
        ) {
          return res.status(400).json({
            status: "error",
            message: "The effective date must be in the future"
          });
        }
      }

      const client = mongoClient;

      if (!client || typeof client.startSession !== "function") {
        return res.status(503).json({
          status: "error",
          message: "Database transaction support is unavailable"
        });
      }

      const session = client.startSession();

      try {
        let resultData = null;

        await session.withTransaction(async () => {
          const request = await db.collection("rentIncreaseRequests")
            .findOne(
              {
                _id: new ObjectId(requestId),
                status: "pending"
              },
              { session }
            );

          if (!request) {
            throw new Error("RENT_REQUEST_NOT_FOUND");
          }

          const tenant = await db.collection("tenants").findOne(
            {
              _id: request.tenantId,
              landlordId: request.landlordId,
              propertyId: request.propertyId,
              status: "active"
            },
            { session }
          );

          if (!tenant) {
            throw new Error("ACTIVE_TENANT_NOT_FOUND");
          }

          if (decision === "approved") {
            const latestRentSchedule = await db.collection("rentSchedules")
  .findOne(
    {
      tenantId: request.tenantId,
      landlordId: request.landlordId,
      status: "approved"
    },
    {
      sort: {
        effectiveDate: -1,
        approvedAt: -1
      },
      session
    }
  );

const currentRent = latestRentSchedule
  ? Number(latestRentSchedule.newRent)
  : Number(tenant.monthlyRent);

if (
  !Number.isFinite(currentRent) ||
  currentRent <= 0 ||
  currentRent !== Number(request.currentRent)
) {
  throw new Error("CURRENT_RENT_CHANGED");
}

if (Number(request.proposedRent) <= currentRent) {
  throw new Error("PROPOSED_RENT_NOT_HIGHER");
}

if (
  latestRentSchedule &&
  effectiveDate <= new Date(latestRentSchedule.effectiveDate)
) {
  throw new Error("EFFECTIVE_DATE_CONFLICT");
}
            const scheduleResult = await db.collection("rentSchedules")
              .insertOne(
                {
                  tenantId: request.tenantId,
                  landlordId: request.landlordId,
                  propertyId: request.propertyId,
                  previousRent: currentRent,
                  newRent: request.proposedRent,
                  effectiveDate,
                  status: "approved",
                  approvedAt: new Date(),
                  createdAt: new Date()
                },
                { session }
              );

            resultData = {
              scheduleId: scheduleResult.insertedId,
              effectiveDate
            };
          }

          const requestResult = await db.collection("rentIncreaseRequests")
            .updateOne(
              {
                _id: new ObjectId(requestId),
                status: "pending"
              },
              {
                $set: {
                  status: decision,
                  effectiveDate,
                  rejectionReason: decision === "rejected"
                    ? rejectionReason.trim()
                    : "",
                  reviewedAt: new Date(),
                  updatedAt: new Date()
                }
              },
              { session }
            );

          if (requestResult.modifiedCount !== 1) {
            throw new Error("RENT_REQUEST_ALREADY_REVIEWED");
          }
        });

        return res.json({
          status: "ok",
          message: decision === "approved"
            ? "Rent increase approved and scheduled"
            : "Rent increase request rejected",
          requestId,
          decision,
          ...(resultData || {})
        });

      } finally {
        await session.endSession();
      }

    } catch (error) {
      if (error.message === "RENT_REQUEST_NOT_FOUND") {
        return res.status(404).json({
          status: "error",
          message: "Pending rent increase request not found"
        });
      }

      if (error.message === "ACTIVE_TENANT_NOT_FOUND") {
        return res.status(409).json({
          status: "error",
          message: "Active tenant not found for this request"
        });
      }

      if (error.message === "CURRENT_RENT_CHANGED") {
        return res.status(409).json({
          status: "error",
          message: "Tenant rent has changed. Review the request again"
        });
      }
if (error.message === "PROPOSED_RENT_NOT_HIGHER") {
  return res.status(400).json({
    status: "error",
    message: "The proposed rent must be higher than the latest approved rent"
  });
}

if (error.message === "EFFECTIVE_DATE_CONFLICT") {
  return res.status(409).json({
    status: "error",
    message: "The effective date must be later than the latest approved rent schedule"
  });
}
      if (error.message === "RENT_REQUEST_ALREADY_REVIEWED") {
        return res.status(409).json({
          status: "error",
          message: "Rent increase request has already been reviewed"
        });
      }

      console.error("Review rent increase error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to review rent increase request"
      });
    }
  }
);


app.post(
  "/api/super-admin/rent-invoices/generate",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const {
        billingMonth,
        billingYear,
        issueDate,
        dueDate,
        scope,
        propertyId,
        tenantIds
      } = req.body || {};

      const month = Number(billingMonth);
      const year = Number(billingYear);

      if (
        !Number.isInteger(month) ||
        month < 1 ||
        month > 12 ||
        !Number.isInteger(year) ||
        year < 2000 ||
        year > 2100
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid billing month and year"
        });
      }

      if (!["all", "property", "tenants"].includes(scope)) {
        return res.status(400).json({
          status: "error",
          message: "Select all tenants, one property, or selected tenants"
        });
      }

      if (
        scope === "property" &&
        (typeof propertyId !== "string" || !ObjectId.isValid(propertyId))
      ) {
        return res.status(400).json({
          status: "error",
          message: "A valid property ID is required"
        });
      }

      if (
        scope === "tenants" &&
        (
          !Array.isArray(tenantIds) ||
          tenantIds.length === 0 ||
          tenantIds.length > 500 ||
          !tenantIds.every(
            id => typeof id === "string" && ObjectId.isValid(id)
          )
        )
      ) {
        return res.status(400).json({
          status: "error",
          message: "Select between 1 and 500 valid tenant IDs"
        });
      }

      function parseDateOnly(value) {
        if (
          typeof value !== "string" ||
          !/^\d{4}-\d{2}-\d{2}$/.test(value)
        ) {
          return null;
        }

        const date = new Date(`${value}T00:00:00.000Z`);

        return !Number.isNaN(date.getTime()) &&
          date.toISOString().slice(0, 10) === value
          ? date
          : null;
      }

      const invoiceDate = parseDateOnly(issueDate);
      const defaultDueDate =
        `${year}-${String(month).padStart(2, "0")}-05`;
      const paymentDueDate = parseDateOnly(dueDate || defaultDueDate);

      if (!invoiceDate || !paymentDueDate) {
        return res.status(400).json({
          status: "error",
          message: "Valid issue and due dates are required (YYYY-MM-DD)"
        });
      }

      if (paymentDueDate < invoiceDate) {
        return res.status(400).json({
          status: "error",
          message: "Invoice due date cannot be earlier than its issue date"
        });
      }

      const tenantFilter = {
        status: { $in: ["active", "ended"] }
      };

      if (scope === "property") {
        tenantFilter.propertyId = new ObjectId(propertyId);
      }

      if (scope === "tenants") {
        tenantFilter._id = {
          $in: tenantIds.map(id => new ObjectId(id))
        };
      }

      const selectedTenants = await db.collection("tenants")
        .find(tenantFilter)
        .toArray();

      const billingStart = new Date(Date.UTC(year, month - 1, 1));
      const billingEndExclusive = new Date(Date.UTC(year, month, 1));
      const lastBillingDay = new Date(
        billingEndExclusive.getTime() - 86400000
      );

      const daysInMonth = Math.round(
        (billingEndExclusive - billingStart) / 86400000
      );

      function toUtcDateOnly(value) {
        if (!value) return null;

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) return null;

        return new Date(Date.UTC(
          date.getUTCFullYear(),
          date.getUTCMonth(),
          date.getUTCDate()
        ));
      }

      const eligibleTenants = selectedTenants.filter(tenant => {
        const start = toUtcDateOnly(tenant.tenancyStartDate);
        const end = tenant.tenancyEndDate
          ? toUtcDateOnly(tenant.tenancyEndDate)
          : null;

        if (!start || (tenant.tenancyEndDate && !end)) return false;
        if (end && end < start) return false;
        if (start >= billingEndExclusive) return false;
        if (end && end < billingStart) return false;

        return true;
      });

      const eligibleIds = eligibleTenants.map(tenant => tenant._id);

      const approvedSchedules = eligibleIds.length
        ? await db.collection("rentSchedules")
            .find({
              tenantId: { $in: eligibleIds },
              status: "approved",
              effectiveDate: { $lt: billingEndExclusive }
            })
            .sort({ effectiveDate: 1, approvedAt: 1 })
            .toArray()
        : [];

      const schedulesByTenant = new Map();

      for (const schedule of approvedSchedules) {
        const effectiveDate = toUtcDateOnly(schedule.effectiveDate);
        const newRent = Number(schedule.newRent);

        if (
          !effectiveDate ||
          !Number.isFinite(newRent) ||
          newRent <= 0
        ) {
          throw new Error("INVALID_APPROVED_RENT_SCHEDULE");
        }

        const key = schedule.tenantId.toString();

        if (!schedulesByTenant.has(key)) {
          schedulesByTenant.set(key, []);
        }

        schedulesByTenant.get(key).push({
          scheduleId: schedule._id,
          effectiveDate,
          newRent
        });
      }

      const calculatedInvoices = [];

      for (const tenant of eligibleTenants) {
        const startDate = toUtcDateOnly(tenant.tenancyStartDate);
        const endDate = tenant.tenancyEndDate
          ? toUtcDateOnly(tenant.tenancyEndDate)
          : lastBillingDay;

        const chargeStart = startDate > billingStart
          ? startDate
          : billingStart;

        const chargeEnd = endDate < lastBillingDay
          ? endDate
          : lastBillingDay;

        let currentRent = Number(tenant.monthlyRent);

        if (!Number.isFinite(currentRent) || currentRent <= 0) {
          continue;
        }

        const schedules =
          schedulesByTenant.get(tenant._id.toString()) || [];

        let scheduleIndex = 0;
        let totalRent = 0;
        let chargeableDays = 0;
        const appliedRentScheduleIds = [];

        for (
          let day = new Date(chargeStart);
          day <= chargeEnd;
          day.setUTCDate(day.getUTCDate() + 1)
        ) {
          while (
            scheduleIndex < schedules.length &&
            schedules[scheduleIndex].effectiveDate <= day
          ) {
            currentRent = schedules[scheduleIndex].newRent;
            appliedRentScheduleIds.push(
              schedules[scheduleIndex].scheduleId
            );
            scheduleIndex++;
          }

          totalRent += currentRent / daysInMonth;
          chargeableDays++;
        }

        if (chargeableDays === 0) continue;

        calculatedInvoices.push({
          tenant,
          amountDue: Math.round(
            (totalRent + Number.EPSILON) * 100
          ) / 100,
          chargeableDays,
          appliedRentScheduleIds
        });
      }

      const propertyIds = [
        ...new Map(
          calculatedInvoices.map(item => [
            item.tenant.propertyId.toString(),
            item.tenant.propertyId
          ])
        ).values()
      ];

      const properties = propertyIds.length
        ? await db.collection("properties")
            .find(
              { _id: { $in: propertyIds } },
              { projection: { title: 1, location: 1 } }
            )
            .toArray()
        : [];

      const propertyMap = new Map(
        properties.map(property => [
          property._id.toString(),
          property
        ])
      );

      const existingInvoices = calculatedInvoices.length
        ? await db.collection("rentInvoices")
            .find({
              tenantId: {
                $in: calculatedInvoices.map(item => item.tenant._id)
              },
              billingYear: year,
              billingMonth: month
            })
            .project({ tenantId: 1 })
            .toArray()
        : [];

      const existingTenantIds = new Set(
        existingInvoices.map(invoice => invoice.tenantId.toString())
      );

      const invoicesToCreate = calculatedInvoices.filter(
        item => !existingTenantIds.has(item.tenant._id.toString())
      );

      const generatedInvoices = [];
      let duplicateCount = calculatedInvoices.length -
        invoicesToCreate.length;
      let skippedMissingProperty = 0;

      for (const item of invoicesToCreate) {
        const tenant = item.tenant;
        const property = propertyMap.get(
          tenant.propertyId.toString()
        );

        if (!property) {
          skippedMissingProperty++;
          continue;
        }

        const invoiceId = new ObjectId();
        const billingPeriod =
          `${year}-${String(month).padStart(2, "0")}`;

        const invoice = {
          _id: invoiceId,
          invoiceNumber: "",
          tenantId: tenant._id,
          landlordId: tenant.landlordId,
          propertyId: tenant.propertyId,
          tenantName: tenant.name,
          tenantEmail: tenant.email || "",
          tenantPhone: tenant.phone || "",
          unitNumber: tenant.unitNumber || "",
          propertyTitle: property.title || "Property",
          propertyLocation: property.location || "",
          billingYear: year,
          billingMonth: month,
          billingPeriod,
          periodStart: billingStart,
          periodEnd: lastBillingDay,
          monthlyRent: Number(tenant.monthlyRent),
          chargeableDays: item.chargeableDays,
          daysInMonth,
          amountDue: item.amountDue,
          amountPaid: 0,
          balance: item.amountDue,
          paymentStatus: "unpaid",
          issueDate: invoiceDate,
          dueDate: paymentDueDate,
          appliedRentScheduleIds: item.appliedRentScheduleIds,
          generatedByRole: req.superAdmin.role,
          generationScope: scope,
          createdAt: new Date(),
          updatedAt: new Date()
        };

        let inserted = false;
        let duplicateTenant = false;

        for (let attempt = 0; attempt < 3 && !inserted; attempt++) {
          invoice.invoiceNumber =
            `HPS-${year}${String(month).padStart(2, "0")}-` +
            crypto.randomBytes(4).toString("hex").toUpperCase();

          try {
            await db.collection("rentInvoices").insertOne(invoice);

            generatedInvoices.push({
              invoiceId: invoiceId.toString(),
              invoiceNumber: invoice.invoiceNumber,
              tenantName: tenant.name,
              amountDue: item.amountDue,
              chargeableDays: item.chargeableDays
            });

            inserted = true;
          } catch (error) {
            if (
              error.code === 11000 &&
              error.keyPattern &&
              error.keyPattern.tenantId
            ) {
              duplicateCount++;
              duplicateTenant = true;
              break;
            }

            if (
              error.code === 11000 &&
              error.keyPattern &&
              error.keyPattern.invoiceNumber
            ) {
              continue;
            }

            throw error;
          }
        }

        if (!inserted && !duplicateTenant) {
          throw new Error("INVOICE_NUMBER_GENERATION_FAILED");
        }
      }

      return res.json({
        status: "ok",
        message: "Invoice generation completed",
        billingPeriod:
          `${year}-${String(month).padStart(2, "0")}`,
        scope,
        summary: {
          selectedTenants: selectedTenants.length,
          eligibleTenants: eligibleTenants.length,
          calculatedInvoices: calculatedInvoices.length,
          generated: generatedInvoices.length,
          skippedDuplicates: duplicateCount,
          skippedMissingProperty,
          skippedInvalidRent:
            eligibleTenants.length - calculatedInvoices.length
        },
        totalAmountGenerated: Math.round(
          generatedInvoices.reduce(
            (total, invoice) => total + invoice.amountDue,
            0
          ) * 100
        ) / 100,
        invoices: generatedInvoices
      });
    } catch (error) {
      console.error("Generate rent invoices error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to process invoice generation"
      });
    }
  }
);

app.get(
  "/api/super-admin/rent-invoices/register",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const month = Number(req.query.billingMonth);
      const year = Number(req.query.billingYear);

      if (
        !Number.isInteger(month) ||
        month < 1 ||
        month > 12 ||
        !Number.isInteger(year) ||
        year < 2000 ||
        year > 2100
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid billing month and year"
        });
      }

      const invoices = await db.collection("rentInvoices")
        .aggregate([
          {
            $match: {
              billingMonth: month,
              billingYear: year
            }
          },
          {
            $lookup: {
              from: "landlords",
              localField: "landlordId",
              foreignField: "_id",
              as: "landlord"
            }
          },
          {
            $unwind: {
              path: "$landlord",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              invoiceNumber: 1,
              tenantName: 1,
              tenantEmail: 1,
              tenantPhone: 1,
              unitNumber: 1,
              propertyTitle: 1,
              billingPeriod: 1,
              amountDue: 1,
              amountPaid: 1,
              balance: 1,
              paymentStatus: 1,
              issueDate: 1,
              dueDate: 1,
              createdAt: 1,
              "landlord.name": 1,
              "landlord.email": 1
            }
          },
          {
            $sort: {
              createdAt: -1
            }
          },
          {
            $limit: 500
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: invoices.length,
        invoices
      });

    } catch (error) {
      console.error("Load rent invoice register error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load rent invoice register"
      });
    }
  }
);

app.get(
  "/api/super-admin/rent-invoices",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const { tenantId, billingMonth, billingYear } = req.query;

      if (!ObjectId.isValid(tenantId || "")) {
        return res.status(400).json({
          status: "error",
          message: "A valid tenant ID is required"
        });
      }

      const month = Number(billingMonth);
      const year = Number(billingYear);

      if (
        !Number.isInteger(month) ||
        month < 1 ||
        month > 12 ||
        !Number.isInteger(year) ||
        year < 2000 ||
        year > 2100
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid billing month and year"
        });
      }

      const invoices = await db.collection("rentInvoices")
        .find({
          tenantId: new ObjectId(tenantId),
          billingMonth: month,
          billingYear: year
        })
        .sort({ createdAt: -1 })
        .toArray();

      return res.json({
        status: "ok",
        count: invoices.length,
        invoices
      });

    } catch (error) {
      console.error("Load rent invoices error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load rent invoices"
      });
    }
  }
);
app.post(
  "/api/super-admin/rent-invoices/:invoiceId/payments",
  requireSuperAdmin,
  async (req, res) => {
    const session = mongoClient.startSession();

    try {
      const { ObjectId } = require("mongodb");
      const { invoiceId } = req.params;
      const { amount, paymentDate, notes } = req.body || {};

      if (!ObjectId.isValid(invoiceId)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid invoice ID"
        });
      }

      if (
        typeof amount !== "number" ||
        !Number.isFinite(amount) ||
        amount <= 0
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid payment amount"
        });
      }

      if (
        typeof paymentDate !== "string" ||
        Number.isNaN(new Date(paymentDate).getTime())
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid payment date"
        });
      }

      let invoiceMissing = false;
      let balanceExceeded = false;
      let updatedInvoice = null;
      let insertedPaymentId = null;

      await session.withTransaction(async () => {
        invoiceMissing = false;
        balanceExceeded = false;
        updatedInvoice = null;
        insertedPaymentId = null;

        const invoices = db.collection("rentInvoices");
        const payments = db.collection("rentPayments");

        const invoice = await invoices.findOne(
          { _id: new ObjectId(invoiceId) },
          { session }
        );

        if (!invoice) {
          invoiceMissing = true;
          return;
        }

        const balance = Number(invoice.balance);

        if (!Number.isFinite(balance) || amount > balance) {
          balanceExceeded = true;
          return;
        }

        const amountPaid = Number(invoice.amountPaid || 0) + amount;
        const remainingBalance = Math.round(
          (balance - amount + Number.EPSILON) * 100
        ) / 100;

        const payment = {
          invoiceId: invoice._id,
          tenantId: invoice.tenantId,
          landlordId: invoice.landlordId,
          propertyId: invoice.propertyId,
          amount,
          paymentDate: new Date(paymentDate),
          paymentMethod: "manual_test",
          paymentReference: `TEST-${crypto.randomBytes(6).toString("hex").toUpperCase()}`,
          notes: typeof notes === "string"
            ? notes.trim().slice(0, 500)
            : "",
          recordedByRole: "super_admin",
          createdAt: new Date()
        };

        const result = await payments.insertOne(payment, { session });
        insertedPaymentId = result.insertedId;

        const updateResult = await invoices.updateOne(
          {
            _id: invoice._id,
            balance: invoice.balance
          },
          {
            $set: {
              amountPaid,
              balance: remainingBalance,
              paymentStatus: remainingBalance === 0
                ? "paid"
                : "partially_paid",
              updatedAt: new Date()
            }
          },
          { session }
        );

        if (!updateResult.matchedCount) {
          throw new Error("INVOICE_UPDATE_CONFLICT");
        }

        updatedInvoice = {
          invoiceNumber: invoice.invoiceNumber,
          amountDue: invoice.amountDue,
          amountPaid,
          balance: remainingBalance,
          paymentStatus: remainingBalance === 0
            ? "paid"
            : "partially_paid"
        };
      });

      if (invoiceMissing) {
        return res.status(404).json({
          status: "error",
          message: "Invoice not found"
        });
      }

      if (balanceExceeded) {
        return res.status(400).json({
          status: "error",
          message: "Payment exceeds the outstanding balance"
        });
      }

      return res.status(201).json({
        status: "ok",
        message: "Simulated rent payment recorded successfully",
        paymentId: insertedPaymentId,
        invoice: updatedInvoice
      });

    } catch (error) {
      console.error("Record rent payment error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to record rent payment"
      });
    } finally {
      await session.endSession();
    }
  }
);

app.get(
  "/api/super-admin/rent-invoices/:invoiceId/payments",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");
      const { invoiceId } = req.params;

      if (!ObjectId.isValid(invoiceId)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid invoice ID"
        });
      }

      const invoice = await db.collection("rentInvoices").findOne(
        { _id: new ObjectId(invoiceId) },
        {
          projection: {
            invoiceNumber: 1,
            tenantName: 1,
            amountDue: 1,
            amountPaid: 1,
            balance: 1,
            paymentStatus: 1
          }
        }
      );

      if (!invoice) {
        return res.status(404).json({
          status: "error",
          message: "Invoice not found"
        });
      }

      const payments = await db.collection("rentPayments")
        .find({ invoiceId: invoice._id })
        .sort({ paymentDate: -1, createdAt: -1 })
        .project({
          amount: 1,
          paymentDate: 1,
          paymentMethod: 1,
          paymentReference: 1,
          notes: 1,
          recordedByRole: 1,
          createdAt: 1
        })
        .toArray();

      return res.json({
        status: "ok",
        invoice,
        count: payments.length,
        payments
      });

    } catch (error) {
      console.error("Load rent payment history error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load rent payment history"
      });
    }
  }
);

app.get(
  "/api/super-admin/rent-payments",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const payments = await db.collection("rentPayments")
        .aggregate([
          {
            $sort: {
              paymentDate: -1,
              createdAt: -1
            }
          },
          {
            $lookup: {
              from: "rentInvoices",
              localField: "invoiceId",
              foreignField: "_id",
              as: "invoice"
            }
          },
          {
            $unwind: {
              path: "$invoice",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              amount: 1,
              paymentDate: 1,
              paymentMethod: 1,
              paymentReference: 1,
              notes: 1,
              createdAt: 1,
              tenantId: 1,
              propertyId: 1,
              invoiceNumber: "$invoice.invoiceNumber",
              tenantName: "$invoice.tenantName",
              billingPeriod: "$invoice.billingPeriod"
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: payments.length,
        payments
      });

    } catch (error) {
      console.error("Load rent payment register error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load rent payment register"
      });
    }
  }
);


app.get(
  "/api/super-admin/tenant-removal-requests",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const requests = await db.collection("tenantRemovalRequests")
        .aggregate([
          {
            $match: {
              status: "pending"
            }
          },
          {
            $lookup: {
              from: "tenants",
              localField: "tenantId",
              foreignField: "_id",
              as: "tenant"
            }
          },
          {
            $unwind: {
              path: "$tenant",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "properties",
              localField: "propertyId",
              foreignField: "_id",
              as: "property"
            }
          },
          {
            $unwind: {
              path: "$property",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "landlords",
              localField: "landlordId",
              foreignField: "_id",
              as: "landlord"
            }
          },
          {
            $unwind: {
              path: "$landlord",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              tenantId: 1,
              landlordId: 1,
              propertyId: 1,
              reason: 1,
              proposedEndDate: 1,
              status: 1,
              createdAt: 1,
              "tenant.name": 1,
              "tenant.phone": 1,
              "tenant.unitNumber": 1,
              "property.title": 1,
              "property.location": 1,
              "landlord.name": 1,
              "landlord.email": 1
            }
          },
          {
            $sort: {
              createdAt: -1
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: requests.length,
        requests
      });

    } catch (error) {
      console.error("Load tenant removal requests error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load tenant removal requests"
      });
    }
  }
);


app.get(
  "/api/super-admin/tenant-removal-history",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const requests = await db.collection("tenantRemovalRequests")
        .aggregate([
          {
            $match: {
              status: { $in: ["approved", "rejected"] }
            }
          },
          {
            $lookup: {
              from: "tenants",
              localField: "tenantId",
              foreignField: "_id",
              as: "tenant"
            }
          },
          {
            $unwind: {
              path: "$tenant",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "properties",
              localField: "propertyId",
              foreignField: "_id",
              as: "property"
            }
          },
          {
            $unwind: {
              path: "$property",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "landlords",
              localField: "landlordId",
              foreignField: "_id",
              as: "landlord"
            }
          },
          {
            $unwind: {
              path: "$landlord",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              tenantId: 1,
              reason: 1,
              proposedEndDate: 1,
              status: 1,
              rejectionReason: 1,
              createdAt: 1,
              reviewedAt: 1,
              "tenant.name": 1,
              "tenant.unitNumber": 1,
              "property.title": 1,
              "landlord.name": 1,
              "landlord.email": 1
            }
          },
          {
            $sort: {
              reviewedAt: -1,
              createdAt: -1
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: requests.length,
        requests
      });

    } catch (error) {
      console.error("Load tenant removal history error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load tenant removal history"
      });
    }
  }
);


app.patch(
  "/api/super-admin/tenant-removal-requests/:requestId",
  requireSuperAdmin,
  async (req, res) => {
    const { ObjectId } = require("mongodb");

    const requestId = req.params.requestId;
    const decision = req.body?.decision;
    const rejectionReason = req.body?.rejectionReason;

    if (!ObjectId.isValid(requestId)) {
      return res.status(400).json({
        status: "error",
        message: "A valid request ID is required"
      });
    }

    if (!["approved", "rejected"].includes(decision)) {
      return res.status(400).json({
        status: "error",
        message: "Decision must be approved or rejected"
      });
    }

    if (
      decision === "rejected" &&
      (typeof rejectionReason !== "string" ||
        !rejectionReason.trim())
    ) {
      return res.status(400).json({
        status: "error",
        message: "A rejection reason is required"
      });
    }

    const client = mongoClient;

    if (!client || typeof client.startSession !== "function") {
      return res.status(503).json({
        status: "error",
        message: "Database transaction support is unavailable"
      });
    }

    const session = client.startSession();

    try {
      const requestObjectId = new ObjectId(requestId);
      const now = new Date();

      let outcome = null;

      await session.withTransaction(async () => {
        const request = await db.collection("tenantRemovalRequests")
          .findOne(
            {
              _id: requestObjectId,
              status: "pending"
            },
            { session }
          );

        if (!request) {
          throw new Error("PENDING_REQUEST_NOT_FOUND");
        }

        if (decision === "approved") {
          const endDate = new Date(request.proposedEndDate);
const startDate = new Date(request.tenantStartDate);

if (
  Number.isNaN(endDate.getTime()) ||
  Number.isNaN(startDate.getTime()) ||
  endDate < startDate ||
  endDate > now
) {
  throw new Error("INVALID_TERMINATION_DATE");
}
           

          const tenantResult = await db.collection("tenants").updateOne(
            {
              _id: request.tenantId,
              landlordId: request.landlordId,
              propertyId: request.propertyId,
              status: "active"
            },
            {
              $set: {
                status: "ended",
                tenancyEndDate: endDate,
                updatedAt: now
              }
            },
            { session }
          );

          if (tenantResult.matchedCount === 0) {
            throw new Error("TENANT_NOT_ACTIVE");
          }
        }

        const requestResult = await db.collection("tenantRemovalRequests")
          .updateOne(
            {
              _id: requestObjectId,
              status: "pending"
            },
            {
              $set: {
                status: decision,
                rejectionReason: decision === "rejected"
                  ? rejectionReason.trim()
                  : "",
                reviewedAt: now,
                updatedAt: now
              }
            },
            { session }
          );

        if (requestResult.modifiedCount !== 1) {
          throw new Error("REQUEST_ALREADY_REVIEWED");
        }

        outcome = {
          requestId,
          decision
        };
      });

      return res.json({
        status: "ok",
        message: decision === "approved"
          ? "Tenant removal approved and tenancy ended"
          : "Tenant removal request rejected",
        ...outcome
      });

    } catch (error) {
      if (error.message === "PENDING_REQUEST_NOT_FOUND") {
        return res.status(404).json({
          status: "error",
          message: "Pending removal request not found"
        });
      }

      if (error.message === "INVALID_TERMINATION_DATE") {
        return res.status(400).json({
          status: "error",
          message: "The proposed end date must not be in the future"
        });
      }

      if (error.message === "TENANT_NOT_ACTIVE") {
        return res.status(409).json({
          status: "error",
          message: "Tenant is no longer active or does not match this request"
        });
      }

      if (error.message === "REQUEST_ALREADY_REVIEWED") {
        return res.status(409).json({
          status: "error",
          message: "Request has already been reviewed"
        });
      }

      console.error("Review tenant removal request error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to review tenant removal request"
      });
    } finally {
      await session.endSession();
    }
  }
);


app.get(
  "/api/super-admin/ended-tenants",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const tenants = await db.collection("tenants")
        .aggregate([
          {
            $match: {
              status: "ended"
            }
          },
          {
            $lookup: {
              from: "properties",
              localField: "propertyId",
              foreignField: "_id",
              as: "property"
            }
          },
          {
            $unwind: {
              path: "$property",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "landlords",
              localField: "landlordId",
              foreignField: "_id",
              as: "landlord"
            }
          },
          {
            $unwind: {
              path: "$landlord",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              name: 1,
              phone: 1,
              unitNumber: 1,
              monthlyRent: 1,
              tenancyStartDate: 1,
              tenancyEndDate: 1,
              "property.title": 1,
              "landlord.name": 1,
              "landlord.email": 1
            }
          },
          {
            $sort: {
              updatedAt: -1
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: tenants.length,
        tenants
      });

    } catch (error) {
      console.error("Load ended tenants error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load ended tenants"
      });
    }
  }
);


app.post(
  "/api/super-admin/tenants/:tenantId/reinstate",
  requireSuperAdmin,
  async (req, res) => {
    const { ObjectId } = require("mongodb");

    const tenantId = req.params.tenantId;
    const reason = req.body?.reason;

    if (!ObjectId.isValid(tenantId)) {
      return res.status(400).json({
        status: "error",
        message: "A valid tenant ID is required"
      });
    }

    if (
      typeof reason !== "string" ||
      reason.trim().length < 5
    ) {
      return res.status(400).json({
        status: "error",
        message: "Please provide a reinstatement reason of at least 5 characters"
      });
    }

    if (!mongoClient || typeof mongoClient.startSession !== "function") {
      return res.status(503).json({
        status: "error",
        message: "Database transaction support is unavailable"
      });
    }

    const session = mongoClient.startSession();

    try {
      const tenantObjectId = new ObjectId(tenantId);
      const now = new Date();

      let reinstatedTenant = null;

      await session.withTransaction(async () => {
        const tenant = await db.collection("tenants").findOne(
          {
            _id: tenantObjectId,
            status: "ended"
          },
          { session }
        );

        if (!tenant) {
          throw new Error("ENDED_TENANT_NOT_FOUND");
        }

        const updateResult = await db.collection("tenants").updateOne(
          {
            _id: tenantObjectId,
            status: "ended"
          },
          {
            $set: {
              status: "active",
              updatedAt: now
            },
            $unset: {
              tenancyEndDate: ""
            }
          },
          { session }
        );

        if (updateResult.modifiedCount !== 1) {
          throw new Error("TENANT_REINSTATEMENT_FAILED");
        }

        await db.collection("tenantReinstatements").insertOne(
          {
            tenantId: tenantObjectId,
            landlordId: tenant.landlordId,
            propertyId: tenant.propertyId,
            previousEndDate: tenant.tenancyEndDate || null,
            reason: reason.trim(),
            reinstatedByRole: req.superAdmin?.role || "super_admin",
            reinstatedAt: now
          },
          { session }
        );

        reinstatedTenant = {
          id: tenantObjectId,
          name: tenant.name,
          status: "active"
        };
      });

      return res.json({
        status: "ok",
        message: "Tenant successfully reinstated",
        tenant: reinstatedTenant
      });

    } catch (error) {
      if (error.message === "ENDED_TENANT_NOT_FOUND") {
        return res.status(404).json({
          status: "error",
          message: "Ended tenant not found"
        });
      }

      if (error.message === "TENANT_REINSTATEMENT_FAILED") {
        return res.status(409).json({
          status: "error",
          message: "Tenant could not be reinstated"
        });
      }

      console.error("Tenant reinstatement error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to reinstate tenant"
      });

    } finally {
      await session.endSession();
    }
  }
);


app.get(
  "/api/super-admin/tenant-reinstatement-history",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const history = await db.collection("tenantReinstatements")
        .aggregate([
          {
            $lookup: {
              from: "tenants",
              localField: "tenantId",
              foreignField: "_id",
              as: "tenant"
            }
          },
          {
            $unwind: {
              path: "$tenant",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "properties",
              localField: "propertyId",
              foreignField: "_id",
              as: "property"
            }
          },
          {
            $unwind: {
              path: "$property",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $lookup: {
              from: "landlords",
              localField: "landlordId",
              foreignField: "_id",
              as: "landlord"
            }
          },
          {
            $unwind: {
              path: "$landlord",
              preserveNullAndEmptyArrays: true
            }
          },
          {
            $project: {
              tenantId: 1,
              previousEndDate: 1,
              reason: 1,
              reinstatedByRole: 1,
              reinstatedAt: 1,
              "tenant.name": 1,
              "tenant.unitNumber": 1,
              "property.title": 1,
              "landlord.name": 1,
              "landlord.email": 1
            }
          },
          {
            $sort: {
              reinstatedAt: -1
            }
          }
        ])
        .toArray();

      return res.json({
        status: "ok",
        count: history.length,
        history
      });

    } catch (error) {
      console.error("Load tenant reinstatement history error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load tenant reinstatement history"
      });
    }
  }
);


app.post("/api/super-admin/landlords", requireSuperAdmin, async (req, res) => {
  try {
    const name = req.body?.name?.trim();
    const email = req.body?.email?.trim().toLowerCase();
    const password = req.body?.password;

    if (!name || !email || typeof password !== "string") {
      return res.status(400).json({
        status: "error",
        message: "Name, email and password are required"
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        status: "error",
        message: "Password must be at least 8 characters long"
      });
    }

    const emailIsValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

    if (!emailIsValid) {
      return res.status(400).json({
        status: "error",
        message: "Please provide a valid email address"
      });
    }

    const existingLandlord = await db.collection("landlords").findOne({
      email
    });

    if (existingLandlord) {
      return res.status(409).json({
        status: "error",
        message: "A landlord with this email already exists"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const landlord = {
      name,
      email,
      passwordHash,
      status: "active",
      createdAt: new Date(),
      updatedAt: new Date()
    };

    const result = await db.collection("landlords").insertOne(landlord);

    return res.status(201).json({
      status: "ok",
      message: "Landlord account created successfully",
      landlord: {
        id: result.insertedId,
        name: landlord.name,
        email: landlord.email,
        status: landlord.status
      }
    });
  } catch (error) {
    if (error.code === 11000) {
      return res.status(409).json({
        status: "error",
        message: "A landlord with this email already exists"
      });
    }

    console.error("Create landlord error:", error);

    return res.status(500).json({
      status: "error",
      message: "Unable to create landlord account"
    });
  }
});
app.patch(
  "/api/super-admin/landlords/:landlordId/password",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const landlordId = req.params.landlordId;
      const password = req.body?.password;

      if (!ObjectId.isValid(landlordId)) {
        return res.status(400).json({
          status: "error",
          message: "A valid landlord ID is required"
        });
      }

      if (typeof password !== "string" || password.length < 8) {
        return res.status(400).json({
          status: "error",
          message: "Password must be at least 8 characters long"
        });
      }

      const passwordHash = await bcrypt.hash(password, 12);

      const result = await db.collection("landlords").updateOne(
        {
          _id: new ObjectId(landlordId)
        },
        {
          $set: {
            passwordHash,
            updatedAt: new Date()
          }
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          status: "error",
          message: "Landlord not found"
        });
      }

      return res.json({
        status: "ok",
        message: "Landlord password updated successfully"
      });
    } catch (error) {
      console.error("Update landlord password error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to update landlord password"
      });
    }
  }
);

app.get(
  "/api/super-admin/properties",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const properties = await db.collection("properties")
        .find(
          {},
          {
            projection: {
              title: 1,
              location: 1,
              propertyType: 1,
              landlordId: 1
            }
          }
        )
        .sort({ createdAt: -1 })
        .toArray();

      return res.json({
        status: "ok",
        count: properties.length,
        properties: properties.map(property => ({
          id: property._id,
          title: property.title || "Untitled property",
          location: property.location || "",
          propertyType: property.propertyType || "",
          landlordId: property.landlordId || null
        }))
      });
    } catch (error) {
      console.error("Super Admin property list error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to load properties"
      });
    }
  }
);

app.patch(
  "/api/super-admin/properties/:propertyId/assign-landlord",
  requireSuperAdmin,
  async (req, res) => {
    try {
      const { ObjectId } = require("mongodb");

      const propertyId = req.params.propertyId;
      const landlordId = req.body?.landlordId;

      if (
        !ObjectId.isValid(propertyId) ||
        !ObjectId.isValid(landlordId)
      ) {
        return res.status(400).json({
          status: "error",
          message: "A valid property ID and landlord ID are required"
        });
      }

      const landlord = await db.collection("landlords").findOne({
        _id: new ObjectId(landlordId),
        status: "active"
      });

      if (!landlord) {
        return res.status(404).json({
          status: "error",
          message: "Active landlord not found"
        });
      }

      const result = await db.collection("properties").updateOne(
        { _id: new ObjectId(propertyId) },
        {
          $set: {
            landlordId: landlord._id,
            updatedAt: new Date()
          }
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          status: "error",
          message: "Property not found"
        });
      }

      return res.json({
        status: "ok",
        message: "Property assigned to landlord successfully",
        propertyId,
        landlord: {
          id: landlord._id,
          name: landlord.name,
          email: landlord.email
        }
      });
    } catch (error) {
      console.error("Assign landlord error:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to assign property to landlord"
      });
    }
  }
);

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  adminSessions.delete(token);

  return res.json({
    status: "ok",
    message: "Logged out successfully"
  });
});
app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    database: db ? "connected" : "not connected"
  });
});
app.post(
  "/api/admin/cloudinary-signature",
  requireAdmin,
  (req, res) => {
    const cloudName = process.env.CLOUDINARY_CLOUD_NAME;
    const apiKey = process.env.CLOUDINARY_API_KEY;
    const apiSecret = process.env.CLOUDINARY_API_SECRET;

    if (!cloudName || !apiKey || !apiSecret) {
      return res.status(503).json({
        status: "error",
        message: "Cloudinary is not configured"
      });
    }

    const timestamp = Math.floor(Date.now() / 1000);
    const folder = "haven-property-solutions";

    const signature = crypto
      .createHash("sha1")
      .update(`folder=${folder}&timestamp=${timestamp}${apiSecret}`)
      .digest("hex");

    res.json({
      cloudName,
      apiKey,
      timestamp,
      folder,
      signature
    });
  }
);
app.post("/api/enquiries", async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const { ObjectId } = require("mongodb");
    const body = req.body || {};

    const propertyId =
      typeof body.propertyId === "string"
        ? body.propertyId.trim()
        : "";

    const name =
      typeof body.name === "string" ? body.name.trim() : "";

    const email =
      typeof body.email === "string"
        ? body.email.trim().toLowerCase()
        : "";

    const phone =
      typeof body.phone === "string" ? body.phone.trim() : "";

    const message =
      typeof body.message === "string"
        ? body.message.trim()
        : "";

    if (!ObjectId.isValid(propertyId)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid property selection"
      });
    }

    if (!name || name.length > 100) {
      return res.status(400).json({
        status: "error",
        message: "Enter your name (maximum 100 characters)"
      });
    }

    if (
      email.length > 254 ||
      (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid email address"
      });
    }

    if (
      phone.length > 30 ||
      (phone && !/^[+()\d\s.-]{6,30}$/.test(phone))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid phone number"
      });
    }

    if (!email && !phone) {
      return res.status(400).json({
        status: "error",
        message: "Provide an email address or phone number"
      });
    }

    if (!message || message.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter your enquiry (maximum 2000 characters)"
      });
    }

    const property = await db.collection("properties").findOne({
      _id: new ObjectId(propertyId),
      status: "published"
    });

    if (!property) {
      return res.status(404).json({
        status: "error",
        message: "Property not found or no longer available"
      });
    }

    await db.collection("enquiries").insertOne({
      propertyId: property._id,
      propertyTitle: property.title,
      propertyLocation: property.location,
      name,
      email,
      phone,
      message,
      status: "new",
      createdAt: new Date()
    });
const notificationUrl = process.env.ENQUIRY_NOTIFICATION_URL;
const notificationSecret =
  process.env.ENQUIRY_NOTIFICATION_SECRET;

if (notificationUrl && notificationSecret) {
  try {
    const notificationResponse = await fetch(notificationUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        secret: notificationSecret,
        name,
        email,
        phone,
        propertyTitle: property.title,
        propertyLocation: property.location,
        message
      }),
      signal: AbortSignal.timeout(10000)
    });

    const notificationResult =
      await notificationResponse.json().catch(() => ({}));

    if (
      !notificationResponse.ok ||
      notificationResult.status !== "ok"
    ) {
      console.error(
        "Email notification was not confirmed:",
        notificationResult.message || notificationResponse.status
      );
    }
  } catch (notificationError) {
    console.error(
      "Email notification failed:",
      notificationError.message
    );
  }
} else {
  console.error("Email notification environment variables are missing.");
}
    return res.status(201).json({
      status: "ok",
      message: "Your enquiry was submitted successfully"
    });
  } catch (error) {
    console.error("Customer enquiry submission failed:", error.message);

    return res.status(500).json({
      status: "error",
      message: "Unable to submit your enquiry. Please try again."
    });
  }
});


app.post("/api/reservations", async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const body = req.body || {};
    const { ObjectId } = require("mongodb");

    const propertyId = String(body.propertyId || "").trim();
    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const phone = String(body.phone || "").trim();
    const checkInDate = String(body.checkInDate || "").trim();
    const checkOutDate = String(body.checkOutDate || "").trim();
    const guestCount = Number(body.guestCount);
    const specialRequests = String(body.specialRequests || "").trim();

    if (!ObjectId.isValid(propertyId)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid property selection"
      });
    }

    if (!name || name.length > 100) {
      return res.status(400).json({
        status: "error",
        message: "Enter your name (maximum 100 characters)"
      });
    }

    if (!email && !phone) {
      return res.status(400).json({
        status: "error",
        message: "Provide an email address or phone number"
      });
    }

    if (
      email.length > 254 ||
      (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid email address"
      });
    }

    if (
      phone.length > 30 ||
      (phone && !/^[+()\d\s.-]{6,30}$/.test(phone))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid phone number"
      });
    }

    const validDate = value => {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;

      const date = new Date(value + "T00:00:00Z");

      return !Number.isNaN(date.getTime()) &&
        date.toISOString().slice(0, 10) === value;
    };

    if (
      !validDate(checkInDate) ||
      !validDate(checkOutDate) ||
      checkOutDate <= checkInDate
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter valid check-in and check-out dates"
      });
    }

    const todayInKenya = new Intl.DateTimeFormat("en-CA", {
      timeZone: "Africa/Nairobi"
    }).format(new Date());

    if (checkInDate < todayInKenya) {
      return res.status(400).json({
        status: "error",
        message: "Check-in date cannot be in the past"
      });
    }

    if (
      !Number.isInteger(guestCount) ||
      guestCount < 1 ||
      guestCount > 50
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid number of guests"
      });
    }

    if (specialRequests.length > 1000) {
      return res.status(400).json({
        status: "error",
        message: "Special requests must not exceed 1000 characters"
      });
    }

    const property = await db.collection("properties").findOne({
      _id: new ObjectId(propertyId),
      status: "published"
    });

    if (
      !property ||
      String(property.listingPurpose || "").toLowerCase() !== "short-stay"
    ) {
      return res.status(404).json({
        status: "error",
        message: "Short-stay property not found or unavailable"
      });
    }

    const capacity = Number(
      property.guestCapacity || property.maxGuests
    );

    if (
      Number.isFinite(capacity) &&
      capacity > 0 &&
      guestCount > capacity
    ) {
      return res.status(400).json({
        status: "error",
        message: "Guest count exceeds this property's capacity"
      });
    }

    const conflictingReservation =
      await db.collection("reservations").findOne({
        propertyId: property._id,
        status: {
          $in: ["approved_awaiting_payment", "confirmed"]
        },
        checkInDate: { $lt: checkOutDate },
        checkOutDate: { $gt: checkInDate }
      });

    if (conflictingReservation) {
      return res.status(409).json({
        status: "error",
        message: "These dates are already reserved. Please choose other dates."
      });
    }

    const reservation = {
      propertyId: property._id,
      propertyTitle: property.title || "Short-stay property",
      propertyLocation: property.location || "",
      name,
      email,
      phone,
      checkInDate,
      checkOutDate,
      guestCount,
      specialRequests,
      status: "pending",
      paymentStatus: "not_requested",
      createdAt: new Date(),
      updatedAt: new Date()
    };

    const result = await db.collection("reservations")
      .insertOne(reservation);

    return res.status(201).json({
      status: "ok",
      reservationId: result.insertedId,
      reservationStatus: "pending",
      message: "Your reservation request has been submitted for review. No payment is required yet."
    });

  } catch (error) {
    console.error("Reservation request failed:", error.message);

    return res.status(500).json({
      status: "error",
      message: "Unable to submit your reservation request. Please try again."
    });
  }
});

app.post("/api/contact", async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const body = req.body || {};
    const name =
      typeof body.name === "string" ? body.name.trim() : "";
    const email =
      typeof body.email === "string"
        ? body.email.trim().toLowerCase()
        : "";
    const messageText =
      typeof body.message === "string"
        ? body.message.trim()
        : "";

    if (!name || name.length > 100) {
      return res.status(400).json({
        status: "error",
        message: "Enter your name (maximum 100 characters)"
      });
    }

    if (
      !email ||
      email.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
      return res.status(400).json({
        status: "error",
        message: "Enter a valid email address"
      });
    }

    if (!messageText || messageText.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter your message (maximum 2000 characters)"
      });
    }

    await db.collection("enquiries").insertOne({
      type: "general_contact",
      propertyTitle: "General Website Contact",
      propertyLocation: "Website contact form",
      name,
      email,
      phone: "",
      message: messageText,
      status: "new",
      createdAt: new Date()
    });

    return res.status(201).json({
      status: "ok",
      message: "Your message has been submitted successfully."
    });
  } catch (error) {
    console.error("General contact submission failed:", error.message);

    return res.status(500).json({
      status: "error",
      message: "Unable to submit your message. Please try again."
    });
  }
});

function escapeShareHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

app.get("/share/property/:id", async (req, res) => {
  try {
    if (!db) {
      return res.status(503).send("Property service is temporarily unavailable.");
    }

    const id = String(req.params.id || "");

    if (!ObjectId.isValid(id)) {
      return res.status(404).send("Property not found.");
    }

    const property = await db.collection("properties").findOne({
      _id: new ObjectId(id),
      status: "published"
    });

    if (!property) {
      return res.status(404).send("Property not found.");
    }

    const title = String(property.title || "Property listing");

    const description = [
      property.location,
      property.listingPurpose,
      property.description
    ].filter(Boolean).join(" - ").slice(0, 200) ||
      "View property details at HALWEK Property Solutions.";

    const image = Array.isArray(property.images)
      ? property.images.find(url =>
          typeof url === "string" &&
          /^https?:\/\//i.test(url.trim())
        )
      : null;

    const shareUrl =
      `${req.protocol}://${req.get("host")}${req.originalUrl}`;

    const propertyUrl =
      "https://zphelly71-coder.github.io/Haven-Property-Solutions-/property.html?id=" +
      encodeURIComponent(String(property._id));

    res.set("Cache-Control", "public, max-age=300");

    res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeShareHtml(title)} | HALWEK Property Solutions</title>
  <meta name="description" content="${escapeShareHtml(description)}">
  <meta property="og:type" content="website">
  <meta property="og:title" content="${escapeShareHtml(title)} | HALWEK Property Solutions">
  <meta property="og:description" content="${escapeShareHtml(description)}">
  <meta property="og:url" content="${escapeShareHtml(shareUrl)}">
  ${image ? `<meta property="og:image" content="${escapeShareHtml(image)}">` : ""}
  <meta name="twitter:card" content="${image ? "summary_large_image" : "summary"}">
  <meta name="twitter:title" content="${escapeShareHtml(title)} | HALWEK Property Solutions">
  <meta name="twitter:description" content="${escapeShareHtml(description)}">
  ${image ? `<meta name="twitter:image" content="${escapeShareHtml(image)}">` : ""}
  <meta http-equiv="refresh" content="0;url=${escapeShareHtml(propertyUrl)}">
</head>
<body>
  <p>Opening property details…</p>
  <p><a href="${escapeShareHtml(propertyUrl)}">View ${escapeShareHtml(title)} on HALWEK Property Solutions</a></p>
  <script>window.location.replace(${JSON.stringify(propertyUrl)});</script>
</body>
</html>`);
  } catch (error) {
    console.error("Property share preview failed:", error.message);
    res.status(500).send("Unable to load this property.");
  }
});

app.get("/api/properties", async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

   
const properties = await db.collection("properties")
  .find(
    { status: "published" },
    {
      projection: {
        title: 1,
        description: 1,
        location: 1,
        price: 1,
        pricePeriod: 1,
        propertyType: 1,
        bedrooms: 1,
        bathrooms: 1,
        images: 1,
        createdAt: 1,
        status: 1,
        listingType: 1,
        listingPurpose: 1,

        // Land details
        landSize: 1,
        landUnit: 1,
        landUse: 1,
        titleDeed: 1,

        // Rental inventory
        rentalArrangement: 1,
        totalRentalUnits: 1,
        availableRentalUnits: 1,

        // Airbnb / short-stay details
        nightlyRate: 1,
        maxGuests: 1,
        minimumNights: 1,
        checkInTime: 1,
        checkOutTime: 1,
        guestCapacity: 1,
        stayAmenities: 1,
        checkInInfo: 1
      }
    }
  )
  .sort({ createdAt: -1 })
  .toArray();

    res.json({
      status: "ok",
      count: properties.length,
      properties
    });
  } catch (error) {
    console.error("Failed to load properties:", error.message);
    res.status(500).json({
      status: "error",
      message: "Unable to load properties"
    });
  }
});



function validateProperty(data) {
  const allowed = [
    "title",
    "description",
    "location",
    "price",
    "pricePeriod",
    "propertyType",
    "listingPurpose",
    "bedrooms",
    "bathrooms",
    "images",
    "status",

    // Land details
    "landSize",
    "landUnit",
    "landUse",
    "titleDeed",

    // Rental inventory
    "rentalArrangement",
    "totalRentalUnits",
    "availableRentalUnits",

    // Airbnb / short-stay details
    "nightlyRate",
    "maxGuests",
    "minimumNights",
    "checkInTime",
    "checkOutTime",
    "guestCapacity",
    "stayAmenities",
    "checkInInfo"
  ];

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return "Invalid property data";
  }

  if (
    typeof data.title !== "string" ||
    !data.title.trim() ||
    data.title.length > 150
  ) {
    return "Title is required (maximum 150 characters)";
  }

  if (
    typeof data.description !== "string" ||
    data.description.length > 5000
  ) {
    return "Description is required and must be under 5000 characters";
  }

  if (
    typeof data.location !== "string" ||
    !data.location.trim() ||
    data.location.length > 200
  ) {
    return "A valid location is required";
  }

  if (
    typeof data.price !== "number" ||
    !Number.isFinite(data.price) ||
    data.price < 0
  ) {
    return "Price must be a valid non-negative number";
  }

  if (
    data.pricePeriod !== undefined &&
    !["month", "week", "day", "night", "once"].includes(data.pricePeriod)
  ) {
    return "Invalid price period";
  }

  if (
    data.status !== undefined &&
    !["draft", "published"].includes(data.status)
  ) {
    return "Status must be draft or published";
  }

  for (const field of ["bedrooms", "bathrooms"]) {
    if (
      data[field] !== undefined &&
      (!Number.isInteger(data[field]) || data[field] < 0 || data[field] > 100)
    ) {
      return "Bedrooms and bathrooms must be whole numbers from 0 to 100";
    }
  }

  if (
    data.images !== undefined &&
    (!Array.isArray(data.images) ||
      data.images.length > 10 ||
      !data.images.every(
        image => typeof image === "string" && image.length <= 2000
      ))
  ) {
    return "Images must be a list of up to 10 image URLs";
  }

  // Rental arrangement
  if (
    data.rentalArrangement !== undefined &&
    !["whole", "units", "rooms"].includes(data.rentalArrangement)
  ) {
    return "Rental arrangement must be whole, units, or rooms";
  }

  // Rental inventory and guest capacity
  for (const field of [
    "totalRentalUnits",
    "availableRentalUnits",
    "guestCapacity"
  ]) {
    if (
      data[field] !== undefined &&
      (!Number.isInteger(data[field]) ||
        data[field] < 0 ||
        data[field] > 10000)
    ) {
      return field + " must be a whole number from 0 to 10000";
    }
  }

  if (
    Number.isInteger(data.totalRentalUnits) &&
    Number.isInteger(data.availableRentalUnits) &&
    data.totalRentalUnits > 0 &&
    data.availableRentalUnits > data.totalRentalUnits
  ) {
    return "Available rental units cannot exceed total rental units";
  }

  // Short-stay numeric fields
  for (const field of ["nightlyRate", "maxGuests", "minimumNights"]) {
    if (
      data[field] !== undefined &&
      (typeof data[field] !== "number" ||
        !Number.isFinite(data[field]) ||
        data[field] < (field === "minimumNights" ? 1 : 0) ||
        data[field] > 1000000)
    ) {
      return "Invalid value for " + field;
    }
  }

  // Short-stay text fields
  for (const field of [
    "checkInTime",
    "checkOutTime",
    "stayAmenities",
    "checkInInfo"
  ]) {
    if (
      data[field] !== undefined &&
      (typeof data[field] !== "string" ||
        data[field].length > (field === "stayAmenities" ||
          field === "checkInInfo" ? 2000 : 100))
    ) {
      return "Invalid text value for " + field;
    }
  }

  return null;
}



function cleanProperty(data) {
  const fields = [
    "title",
    "description",
    "location",
    "price",
    "pricePeriod",
    "propertyType",
    "listingPurpose",
    "bedrooms",
    "bathrooms",
    "images",
    "status",

    // Land details
    "landSize",
    "landUnit",
    "landUse",
    "titleDeed",

    // Rental inventory
    "rentalArrangement",
    "totalRentalUnits",
    "availableRentalUnits",

    // Airbnb / short-stay details
    "nightlyRate",
    "maxGuests",
    "minimumNights",
    "checkInTime",
    "checkOutTime",
    "guestCapacity",
    "stayAmenities",
    "checkInInfo"
  ];

  const result = {};

  for (const field of fields) {
    if (data[field] !== undefined) {
      result[field] = data[field];
    }
  }

  if (typeof result.title === "string") {
    result.title = result.title.trim();
  }

  if (typeof result.location === "string") {
    result.location = result.location.trim();
  }

  if (typeof result.stayAmenities === "string") {
    result.stayAmenities = result.stayAmenities.trim();
  }

  if (typeof result.checkInInfo === "string") {
    result.checkInInfo = result.checkInInfo.trim();
  }

  return result;
}

app.patch("/api/admin/enquiries/:id", requireAdmin, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const { ObjectId } = require("mongodb");
    const id = req.params.id;
    const newStatus = req.body?.status;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid enquiry ID"
      });
    }

    if (!["new", "contacted", "closed", "converted"].includes(newStatus)) {
  return res.status(400).json({
    status: "error",
    message: "Status must be new, contacted, closed, or converted"
  });
}

    const now = new Date();

const update = {
  $set: {
    status: newStatus,
    updatedAt: now
  }
};

if (newStatus === "converted") {
  update.$set.convertedAt = now;
} else {
  update.$unset = { convertedAt: "" };
}

const result = await db.collection("enquiries").updateOne(
  { _id: new ObjectId(id) },
  update
);

    if (!result.matchedCount) {
      return res.status(404).json({
        status: "error",
        message: "Enquiry not found"
      });
    }

    res.json({
      status: "ok",
      message: "Enquiry status updated"
    });
  } catch (error) {
    console.error("Enquiry status update failed:", error.message);

    res.status(500).json({
      status: "error",
      message: "Unable to update enquiry status"
    });
  }
});
app.get("/api/admin/reports/monthly", requireAdmin, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const nairobiParts = Object.fromEntries(
      new Intl.DateTimeFormat("en-US", {
        timeZone: "Africa/Nairobi",
        year: "numeric",
        month: "2-digit"
      }).formatToParts(new Date()).map(part => [
        part.type,
        part.value
      ])
    );

    const year = Number(nairobiParts.year);
    const month = Number(nairobiParts.month) - 1;

    const months = Array.from({ length: 12 }, (_, index) =>
      new Date(Date.UTC(year, month - 11 + index, 1))
        .toISOString()
        .slice(0, 7)
    );

    const startDate = new Date(
      Date.UTC(year, month - 11, 1) - 3 * 60 * 60 * 1000
    );

    const [enquiryMonths, conversionMonths, popularProperties] =
      await Promise.all([
        db.collection("enquiries").aggregate([
          { $match: { createdAt: { $gte: startDate } } },
          {
            $group: {
              _id: {
                $dateToString: {
                  format: "%Y-%m",
                  date: "$createdAt",
                  timezone: "Africa/Nairobi"
                }
              },
              count: { $sum: 1 }
            }
          }
        ]).toArray(),

        db.collection("enquiries").aggregate([
          {
            $match: {
              status: "converted",
              convertedAt: { $gte: startDate }
            }
          },
          {
            $group: {
              _id: {
                $dateToString: {
                  format: "%Y-%m",
                  date: "$convertedAt",
                  timezone: "Africa/Nairobi"
                }
              },
              count: { $sum: 1 }
            }
          }
        ]).toArray(),

        db.collection("enquiries").aggregate([
          {
  $match: {
    createdAt: { $gte: startDate },
    propertyId: { $exists: true, $nin: [null, ""] }
  }
},
          {
            $group: {
              _id: "$propertyId",
              title: { $first: "$propertyTitle" },
              location: { $first: "$propertyLocation" },
              enquiries: { $sum: 1 }
            }
          },
          { $sort: { enquiries: -1 } },
          { $limit: 5 }
        ]).toArray()
      ]);

    const enquiryCounts = Object.fromEntries(
      enquiryMonths.map(item => [item._id, item.count])
    );

    const conversionCounts = Object.fromEntries(
      conversionMonths.map(item => [item._id, item.count])
    );

    const monthly = months.map(monthKey => ({
      month: monthKey,
      enquiries: enquiryCounts[monthKey] || 0,
      conversions: conversionCounts[monthKey] || 0
    }));

    res.json({
      status: "ok",
      period: "Last 12 months",
      monthly,
      popularProperties: popularProperties.map(item => ({
        title: item.title || "Untitled property",
        location: item.location || "Location not recorded",
        enquiries: item.enquiries
      }))
    });
  } catch (error) {
    console.error("Monthly report failed:", error.message);

    res.status(500).json({
      status: "error",
      message: "Unable to generate monthly business report"
    });
  }
});

app.get("/api/admin/reports/financial", requireAdmin, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const [deals, expenses] = await Promise.all([
      db.collection("financial_deals").find({}).toArray(),
      db.collection("business_expenses").find({}).toArray()
    ]);

   
const totals = {
  deals: deals.length,
  commissionsEarned: 0,
  commissionsReceived: 0,
  commissionOutstanding: 0,
  resaleRevenue: 0,
  resaleReceipts: 0,
  resaleOutstanding: 0,
  purchaseCosts: 0,
  purchasePayments: 0,
  purchaseOutstanding: 0,
  directDealExpenses: 0,
  resaleProfit: 0,
  businessExpenses: 0
};


    for (const deal of deals) {
      const amount = Number(deal.transactionAmount) || 0;
      const commission = Number(deal.commissionEarned) || 0;
      const purchaseCost = Number(deal.purchaseCost) || 0;
      const directExpenses = Number(deal.directExpenses) || 0;
     
const legacyPaymentReceived =
  Number(deal.paymentReceived) || 0;

const commissionReceived =
  (Number(deal.commissionReceivedTotal) || 0) +
  (deal.transactionType !== "resale"
    ? legacyPaymentReceived
    : 0);

const resaleReceived =
  (Number(deal.resaleReceivedTotal) || 0) +
  (deal.transactionType === "resale"
    ? legacyPaymentReceived
    : 0);

      const purchasePaid =
        Number(deal.purchasePaidTotal) || 0;

      if (deal.transactionType === "resale") {
        totals.resaleRevenue += amount;
        totals.resaleReceipts += resaleReceived;
        totals.resaleOutstanding += Math.max(
  0,
  amount - resaleReceived
);
        totals.purchaseCosts += purchaseCost;
        totals.purchasePayments += purchasePaid;
        totals.purchaseOutstanding += Math.max(
  0,
  purchaseCost - purchasePaid
);
        totals.directDealExpenses += directExpenses;
        totals.resaleProfit += amount - purchaseCost - directExpenses;
     
} else {
  totals.commissionsEarned += commission;
  totals.commissionsReceived += commissionReceived;
  totals.commissionOutstanding += Math.max(
    0,
    commission - commissionReceived
  );
}

    }

    for (const expense of expenses) {
      totals.businessExpenses += Number(expense.amount) || 0;
    }

    totals.estimatedNetProfit =
      totals.resaleProfit +
      totals.commissionsEarned -
      totals.businessExpenses;
    totals.totalOutstanding =
  totals.commissionOutstanding +
  totals.resaleOutstanding;

    res.json({
      status: "ok",
      currency: "KES",
      totals
    });
  } catch (error) {
    console.error("Financial report failed:", error.message);
    res.status(500).json({
      status: "error",
      message: "Unable to generate financial report"
    });
  }
});


app.get("/api/admin/reservations", requireAdmin, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const reservations = await db.collection("reservations")
      .find(
        {},
        {
          projection: {
            propertyId: 1,
            propertyTitle: 1,
            propertyLocation: 1,
            name: 1,
            email: 1,
            phone: 1,
            checkInDate: 1,
            checkOutDate: 1,
            guestCount: 1,
            specialRequests: 1,
            status: 1,
            paymentStatus: 1,
            nightlyRate: 1,
nights: 1,
totalAmount: 1,
depositPercentage: 1,
depositAmount: 1,
balanceAmount: 1,
currency: 1,
            createdAt: 1,
            updatedAt: 1,
            reviewedAt: 1,
            reviewNote: 1
          }
        }
      )
      .sort({ createdAt: -1 })
      .limit(200)
      .toArray();

    return res.json({
      status: "ok",
      count: reservations.length,
      reservations
    });

  } catch (error) {
    console.error("Admin reservation list failed:", error);

    return res.status(500).json({
      status: "error",
      message: "Unable to load reservations"
    });
  }
});


app.patch(
  "/api/admin/reservations/:id",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const { ObjectId } = require("mongodb");

      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid reservation ID"
        });
      }

      const reservationId = new ObjectId(req.params.id);
      const action = String(req.body?.action || "").trim();
      const reviewNote = String(req.body?.reviewNote || "").trim();

      if (!["approve", "decline"].includes(action)) {
        return res.status(400).json({
          status: "error",
          message: "Choose approve or decline"
        });
      }

      if (reviewNote.length > 500) {
        return res.status(400).json({
          status: "error",
          message: "Review note must not exceed 500 characters"
        });
      }

      const reservations = db.collection("reservations");

      const reservation = await reservations.findOne({
        _id: reservationId
      });

      if (!reservation) {
        return res.status(404).json({
          status: "error",
          message: "Reservation not found"
        });
      }

      if (reservation.status !== "pending") {
        return res.status(409).json({
          status: "error",
          message: "This reservation has already been reviewed"
        });
      }

      let newStatus = "declined";
      let pricing = {};

      if (action === "approve") {
        const conflict = await reservations.findOne({
          _id: { $ne: reservationId },
          propertyId: reservation.propertyId,
          status: {
            $in: ["approved_awaiting_payment", "confirmed"]
          },
          checkInDate: { $lt: reservation.checkOutDate },
          checkOutDate: { $gt: reservation.checkInDate }
        });

        if (conflict) {
          return res.status(409).json({
            status: "error",
            message: "These dates overlap an approved or confirmed reservation. This request cannot be approved."
          });
        }

        const property = await db.collection("properties").findOne({
  _id: reservation.propertyId,
  status: "published"
});

const nightlyRate = Number(property?.nightlyRate || 0);

const checkIn = new Date(reservation.checkInDate + "T00:00:00Z");
const checkOut = new Date(reservation.checkOutDate + "T00:00:00Z");

const nights = Math.round(
  (checkOut.getTime() - checkIn.getTime()) / 86400000
);

if (!Number.isFinite(nightlyRate) || nightlyRate <= 0 || nights < 1) {
  return res.status(400).json({
    status: "error",
    message: "This property needs a valid nightly rate before approval."
  });
}

const minimumNights = Number(property.minimumNights || 1);

if (nights < minimumNights) {
  return res.status(400).json({
    status: "error",
    message: `This property requires at least ${minimumNights} nights.`
  });
}

const totalAmount = Math.round(nightlyRate * nights);
const depositAmount = Math.ceil(totalAmount * 0.30);

pricing = {
  nightlyRate,
  nights,
  totalAmount,
  depositPercentage: 30,
  depositAmount,
  balanceAmount: totalAmount - depositAmount,
  currency: "KES"
};

newStatus = "approved_awaiting_payment";
      }

     const updateResult = await reservations.updateOne(
  {
    _id: reservationId,
    status: "pending"
  },
  {
    $set: {
      status: newStatus,
      paymentStatus: action === "approve"
        ? "awaiting_deposit"
        : "not_requested",
      ...(action === "approve" ? pricing : {}),
      reviewNote,
      reviewedAt: new Date(),
      updatedAt: new Date()
    }
  }
);

      if (updateResult.modifiedCount !== 1) {
        return res.status(409).json({
          status: "error",
          message: "This reservation was already reviewed. Refresh the reservations list."
        });
      }

     return res.json({
  status: "ok",
  reservationStatus: newStatus,
  paymentStatus: action === "approve"
    ? "awaiting_deposit"
    : "not_requested",
  ...(action === "approve" ? pricing : {}),
        message: action === "approve"
          ? "Reservation approved. Payment has not been requested."
          : "Reservation declined successfully."
      });

    } catch (error) {
      console.error("Admin reservation review failed:", error);

      return res.status(500).json({
        status: "error",
        message: "Unable to review this reservation"
      });
    }
  }
);

app.post(
  "/api/admin/reservations/:id/request-deposit",
  requireAdmin,
  async (req, res) => {
    let pendingId = null;

    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      if (MPESA_ENVIRONMENT !== "sandbox") {
        return res.status(400).json({
          status: "error",
          message: "Short-stay deposit testing is restricted to the M-Pesa sandbox"
        });
      }

      const { ObjectId } = require("mongodb");

      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid reservation ID"
        });
      }

      const reservationId = new ObjectId(req.params.id);
      const reservations = db.collection("reservations");

      const reservation = await reservations.findOne({
        _id: reservationId
      });

      if (!reservation) {
        return res.status(404).json({
          status: "error",
          message: "Reservation not found"
        });
      }

      if (
        reservation.status !== "approved_awaiting_payment" ||
        reservation.paymentStatus !== "awaiting_deposit"
      ) {
        return res.status(409).json({
          status: "error",
          message: "This reservation is not awaiting a deposit"
        });
      }

      const depositAmount = Number(reservation.depositAmount);

      if (
        !Number.isSafeInteger(depositAmount) ||
        depositAmount < 1
      ) {
        return res.status(400).json({
          status: "error",
          message: "Invalid reservation deposit amount"
        });
      }

      const normalizedPhone = normalizeKenyanPhone(
        reservation.phone || ""
      );

      if (!normalizedPhone) {
        return res.status(400).json({
          status: "error",
          message: "The reservation does not have a valid Kenyan phone number"
        });
      }

      const phoneNumber = normalizedPhone.replace(/^\+/, "");

      const requests = db.collection("mpesa_stk_requests");

      const existingRequest = await requests.findOne({
        reservationId,
        purpose: "short_stay_deposit",
        status: {
          $in: [
            "initiating",
            "pending",
            "verification_required",
            "verification_error"
          ]
        }
      });

      if (existingRequest) {
        return res.status(409).json({
          status: "error",
          message: "An existing deposit payment request is still being processed",
          requestStatus: existingRequest.status
        });
      }

      const saved = await requests.insertOne({
        reservationId,
        propertyId: reservation.propertyId,
        purpose: "short_stay_deposit",
        direction: "received",
        amount: depositAmount,
        phoneNumber,
        status: "initiating",
        createdAt: new Date(),
        updatedAt: new Date()
      });

      pendingId = saved.insertedId;

      const stk = await initiateMpesaStkPush({
        phoneNumber,
        amount: depositAmount,
        accountReference: `HPSD${String(pendingId).slice(-8)}`
      });

      await requests.updateOne(
        {
          _id: pendingId,
          status: "initiating"
        },
        {
          $set: {
            status: "pending",
            merchantRequestId: stk.MerchantRequestID,
            checkoutRequestId: stk.CheckoutRequestID,
            responseCode: stk.ResponseCode,
            updatedAt: new Date()
          }
        }
      );

      await reservations.updateOne(
        {
          _id: reservationId,
          status: "approved_awaiting_payment",
          paymentStatus: "awaiting_deposit"
        },
        {
          $set: {
            paymentStatus: "stk_pending",
            depositStkRequestId: pendingId,
            updatedAt: new Date()
          }
        }
      );

      const earlyEvent = await db
        .collection("mpesa_callback_events")
        .findOne({
          checkoutRequestId: String(stk.CheckoutRequestID),
          status: "unmatched"
        });

      if (earlyEvent?.callback?.Body?.stkCallback) {
        const earlyCallback = earlyEvent.callback.Body.stkCallback;

        if (
          String(earlyCallback.CheckoutRequestID) ===
          String(stk.CheckoutRequestID)
        ) {
          const attached = await requests.updateOne(
            {
              _id: pendingId,
              checkoutRequestId: String(stk.CheckoutRequestID),
              status: "pending"
            },
            {
              $set: {
                status: "verification_required",
                callbackData: earlyCallback,
                callbackReceivedAt:
                  earlyEvent.receivedAt || new Date(),
                updatedAt: new Date()
              }
            }
          );

          if (attached.modifiedCount === 1) {
            await db
              .collection("mpesa_callback_events")
              .updateOne(
                {
                  _id: earlyEvent._id,
                  status: "unmatched"
                },
                {
                  $set: {
                    status: "attached",
                    attachedAt: new Date()
                  }
                }
              );
          }
        }
      }

      return res.status(202).json({
        status: "ok",
        message: "Deposit STK Push accepted; awaiting payment result",
        requestId: pendingId,
        checkoutRequestId: stk.CheckoutRequestID
      });

    } catch (error) {
      console.error(
        "Reservation deposit STK initiation failed:",
        error.message
      );

      if (pendingId && db) {
        await db.collection("mpesa_stk_requests").updateOne(
          {
            _id: pendingId,
            status: "initiating"
          },
          {
            $set: {
              status: "initiation_error",
              errorMessage: error.message,
              updatedAt: new Date()
            }
          }
        );
      }

      return res.status(502).json({
        status: "error",
        message: "Unable to initiate the reservation deposit payment"
      });
    }
  }
);


app.get("/api/admin/enquiries", requireAdmin, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const enquiries = await db.collection("enquiries")
      .find(
        {},
        {
          projection: {
            propertyId: 1,
            propertyTitle: 1,
            propertyLocation: 1,
            name: 1,
            email: 1,
            phone: 1,
            message: 1,
            status: 1,
            createdAt: 1
          }
        }
      )
      .sort({ createdAt: -1 })
      .limit(100)
      .toArray();
const totalEnquiries = await db.collection("enquiries")
  .countDocuments({});

const statusGroups = await db.collection("enquiries")
  .aggregate([
    {
      $group: {
        _id: { $ifNull: ["$status", "new"] },
        count: { $sum: 1 }
      }
    }
  ])
  .toArray();

const summary = {
  total: totalEnquiries,
  new: 0,
  contacted: 0,
  closed: 0,
  converted: 0
};

for (const group of statusGroups) {
  if (["new", "contacted", "closed", "converted"].includes(group._id)) {
    summary[group._id] = group.count;
  }
}
    res.json({
  status: "ok",
  count: enquiries.length,
  enquiries,
  summary
});
  } catch (error) {
    console.error("Admin enquiry list failed:", error.message);

    res.status(500).json({
      status: "error",
      message: "Unable to load customer enquiries"
    });
  }
});
app.get("/api/admin/properties", requireAdmin, async (req, res) => {
  try {
    const properties = await db.collection("properties")
      .find({})
      .sort({ createdAt: -1 })
      .toArray();

    res.json({
      status: "ok",
      count: properties.length,
      properties
    });
  } catch (error) {
    console.error("Admin property list failed:", error.message);
    res.status(500).json({
      status: "error",
      message: "Unable to load admin properties"
    });
  }
});

app.post("/api/properties", requireAdmin, async (req, res) => {
  try {
    const error = validateProperty(req.body);

    if (error) {
      return res.status(400).json({ status: "error", message: error });
    }

    const property = {
      ...cleanProperty(req.body),
      status: req.body.status || "published",
      createdAt: new Date()
    };

    const result = await db.collection("properties").insertOne(property);

    res.status(201).json({
      status: "ok",
      id: result.insertedId
    });
  } catch (error) {
    console.error("Create property failed:", error.message);
    res.status(500).json({ status: "error", message: "Unable to create property" });
  }
});


app.patch("/api/properties/:id", requireAdmin, async (req, res) => {
  try {
    const { ObjectId } = require("mongodb");

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid property ID"
      });
    }

    const changes = cleanProperty(req.body);

    if (Object.keys(changes).length === 0) {
      return res.status(400).json({
        status: "error",
        message: "No changes supplied"
      });
    }

   
    
const allowed = [
  "title",
  "description",
  "location",
  "price",
  "pricePeriod",
  "propertyType",
  "listingPurpose",
  "bedrooms",
  "bathrooms",
  "images",
  "status",

  // Land details
  "landSize",
  "landUnit",
  "landUse",
  "titleDeed",

  // Rental inventory
  "rentalArrangement",
  "totalRentalUnits",
  "availableRentalUnits",

  // Airbnb / short-stay details
  "nightlyRate",
  "maxGuests",
  "minimumNights",
  "checkInTime",
  "checkOutTime",
  "guestCapacity",
  "stayAmenities",
  "checkInInfo"
];


    for (const key of Object.keys(changes)) {
      if (!allowed.includes(key)) {
        return res.status(400).json({
          status: "error",
          message: "Unsupported property field"
        });
      }
    }

    const current = await db.collection("properties").findOne({
      _id: new ObjectId(req.params.id)
    });

    if (!current) {
      return res.status(404).json({
        status: "error",
        message: "Property not found"
      });
    }

    const error = validateProperty({
      ...current,
      ...changes
    });

    if (error) {
      return res.status(400).json({
        status: "error",
        message: error
      });
    }

    await db.collection("properties").updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: changes }
    );

    res.json({
      status: "ok",
      message: "Property updated"
    });
  } catch (error) {
    console.error("Update property failed:", error.message);
    res.status(500).json({
      status: "error",
      message: "Unable to update property"
    });
  }
});


app.delete("/api/properties/:id", requireAdmin, async (req, res) => {
  try {
    const { ObjectId } = require("mongodb");

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ status: "error", message: "Invalid property ID" });
    }

    const result = await db.collection("properties").deleteOne({
      _id: new ObjectId(req.params.id)
    });

    if (!result.deletedCount) {
      return res.status(404).json({ status: "error", message: "Property not found" });
    }

    res.json({ status: "ok", message: "Property deleted" });
  } catch (error) {
    console.error("Delete property failed:", error.message);
    res.status(500).json({ status: "error", message: "Unable to delete property" });
  }
});

function validateMoney(value, fieldName) {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value < 0
  ) {
    return `${fieldName} must be a non-negative number`;
  }

  return null;
}

app.get(
  "/api/admin/financial-deals",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const deals = await db
        .collection("financial_deals")
        .find({})
        .sort({ transactionDate: -1 })
        .limit(500)
        .toArray();

      res.json({
        status: "ok",
        count: deals.length,
        deals
      });
    } catch (error) {
      console.error("Financial deals load failed:", error.message);

      res.status(500).json({
        status: "error",
        message: "Unable to load financial deals"
      });
    }
  }
);

app.post(
  "/api/admin/financial-deals",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const body = req.body || {};
      const allowedTypes = ["sale", "rental", "resale"];

      if (
        typeof body.propertyTitle !== "string" ||
        !body.propertyTitle.trim() ||
        body.propertyTitle.trim().length > 150
      ) {
        return res.status(400).json({
          status: "error",
          message: "A valid property title is required"
        });
      }

      if (!allowedTypes.includes(body.transactionType)) {
        return res.status(400).json({
          status: "error",
          message: "Transaction type must be sale, rental, or resale"
        });
      }

      for (const field of [
        "transactionAmount",
        "commissionEarned",
        "purchaseCost",
        "directExpenses",
        "paymentReceived"
      ]) {
        const value = body[field] ?? 0;
        const error = validateMoney(value, field);

        if (error) {
          return res.status(400).json({
            status: "error",
            message: error
          });
        }
      }

      const transactionDate = new Date(body.transactionDate);

      if (
        typeof body.transactionDate !== "string" ||
        !body.transactionDate ||
        Number.isNaN(transactionDate.getTime())
      ) {
        return res.status(400).json({
          status: "error",
          message: "A valid transaction date is required"
        });
      }

     
const deal = {
  propertyTitle: body.propertyTitle.trim(),
  transactionType: body.transactionType,
  transactionDate,
  transactionAmount: body.transactionAmount ?? 0,
  commissionEarned: body.commissionEarned ?? 0,
  purchaseCost: body.purchaseCost ?? 0,
  directExpenses: body.directExpenses ?? 0,
  paymentReceived: body.paymentReceived ?? 0,
  commissionReceivedTotal: 0,
  resaleReceivedTotal: 0,
  purchasePaidTotal: 0,
  notes: typeof body.notes === "string"
    ? body.notes.trim().slice(0, 1000)
    : "",
  createdAt: new Date(),
  updatedAt: new Date()
};

      
const expectedPayment =
  deal.transactionType === "resale"
    ? deal.transactionAmount
    : deal.commissionEarned;

deal.outstandingAmount = Math.max(
  0,
  expectedPayment - deal.paymentReceived
);


      const result = await db
        .collection("financial_deals")
        .insertOne(deal);

      res.status(201).json({
        status: "ok",
        message: "Financial deal saved",
        id: result.insertedId
      });
    } catch (error) {
      console.error("Financial deal save failed:", error.message);

      res.status(500).json({
        status: "error",
        message: "Unable to save financial deal"
      });
    }
  }
);

app.get(
  "/api/admin/business-expenses",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const expenses = await db
        .collection("business_expenses")
        .find({})
        .sort({ expenseDate: -1 })
        .limit(500)
        .toArray();

      res.json({
        status: "ok",
        count: expenses.length,
        expenses
      });
    } catch (error) {
      console.error("Business expenses load failed:", error.message);

      res.status(500).json({
        status: "error",
        message: "Unable to load business expenses"
      });
    }
  }
);

app.post(
  "/api/admin/business-expenses",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const body = req.body || {};
      const category = body.category;
      const description =
        typeof body.description === "string"
          ? body.description.trim()
          : "";
      const amount = body.amount;
      const expenseDate = new Date(body.expenseDate);

      const allowedCategories = [
        "marketing",
        "transport",
        "repairs",
        "office",
        "other"
      ];

      if (!allowedCategories.includes(category)) {
        return res.status(400).json({
          status: "error",
          message: "Select a valid expense category"
        });
      }

      if (!description || description.length > 300) {
        return res.status(400).json({
          status: "error",
          message: "Enter a description (maximum 300 characters)"
        });
      }

      const amountError = validateMoney(amount, "Amount");

      if (amountError || amount <= 0) {
        return res.status(400).json({
          status: "error",
          message: amountError || "Amount must be greater than zero"
        });
      }

      if (
        typeof body.expenseDate !== "string" ||
        !body.expenseDate ||
        Number.isNaN(expenseDate.getTime())
      ) {
        return res.status(400).json({
          status: "error",
          message: "Enter a valid expense date"
        });
      }

      const expense = {
        category,
        description,
        amount,
        expenseDate,
        currency: "KES",
        createdAt: new Date(),
        updatedAt: new Date()
      };

      const result = await db
        .collection("business_expenses")
        .insertOne(expense);

      res.status(201).json({
        status: "ok",
        message: "Business expense saved",
        id: result.insertedId
      });
    } catch (error) {
      console.error("Business expense save failed:", error.message);

      res.status(500).json({
        status: "error",
        message: "Unable to save business expense"
      });
    }
  }
);

app.post(
  "/api/admin/financial-deals/:dealId/payments",
  requireAdmin,
  async (req, res) => {
    if (!db) {
      return res.status(503).json({
        status: "error",
        message: "Database not connected"
      });
    }

    const { dealId } = req.params;
    const body = req.body || {};

    if (!ObjectId.isValid(dealId)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid property deal ID"
      });
    }

    if (!["received", "paid"].includes(body.direction)) {
      return res.status(400).json({
        status: "error",
        message: "Direction must be received or paid"
      });
    }

    if (
      typeof body.amount !== "number" ||
      !Number.isFinite(body.amount) ||
      body.amount <= 0
    ) {
      return res.status(400).json({
        status: "error",
        message: "Payment amount must be greater than zero"
      });
    }

    if (
      typeof body.paymentDate !== "string" ||
      !body.paymentDate ||
      Number.isNaN(new Date(body.paymentDate).getTime())
    ) {
      return res.status(400).json({
        status: "error",
        message: "A valid payment date is required"
      });
    }

    const allowedPurposes = [
      "commission",
      "resale_receipt",
      "purchase_payment"
    ];

    if (!allowedPurposes.includes(body.purpose)) {
      return res.status(400).json({
        status: "error",
        message:
          "Purpose must be commission, resale_receipt, or purchase_payment"
      });
    }

    const session = mongoClient.startSession();
    let balanceExceeded = false;
    let dealMissing = false;
    let invalidPurposeForDeal = false;
    let insertedPaymentId;

    try {
      await session.withTransaction(async () => {
        balanceExceeded = false;
        dealMissing = false;
        invalidPurposeForDeal = false;
        insertedPaymentId = undefined;

        const deals = db.collection("financial_deals");
        const deal = await deals.findOne(
          { _id: new ObjectId(dealId) },
          { session }
        );

        if (!deal) {
          dealMissing = true;
          return;
        }

        let allowedTotal;
        let totalField;
        let legacyPaymentReceived = 0;

        if (body.purpose === "commission") {
          if (
            !["sale", "rental"].includes(deal.transactionType) ||
            body.direction !== "received"
          ) {
            invalidPurposeForDeal = true;
            return;
          }
          allowedTotal = deal.commissionEarned || 0;
          totalField = "commissionReceivedTotal";
        } else if (body.purpose === "resale_receipt") {
          if (
            deal.transactionType !== "resale" ||
            body.direction !== "received"
          ) {
            invalidPurposeForDeal = true;
            return;
          }
          allowedTotal = deal.transactionAmount || 0;
          totalField = "resaleReceivedTotal";
        } else {
          if (
            deal.transactionType !== "resale" ||
            body.direction !== "paid"
          ) {
            invalidPurposeForDeal = true;
            return;
          }
          allowedTotal = deal.purchaseCost || 0;
          totalField = "purchasePaidTotal";
        }
                if (
          body.purpose === "commission" ||
          body.purpose === "resale_receipt"
        ) {
          legacyPaymentReceived =
            Number(deal.paymentReceived) || 0;
        }

        // The conditional update atomically reserves room for this payment.
        // The transaction keeps the total and payment-ledger entry in sync.
        const updateResult = await deals.updateOne(
          {
            _id: new ObjectId(dealId),
            $expr: {
              $lte: [
                {
                  $add: [
  { $ifNull: [`$${totalField}`, 0] },
  legacyPaymentReceived,
  body.amount
]
                },
                allowedTotal
              ]
            }
          },
          {
            $inc: { [totalField]: body.amount },
            $set: { updatedAt: new Date() }
          },
          { session }
        );

        if (!updateResult.matchedCount) {
          balanceExceeded = true;
          return;
        }

        const payment = {
          dealId: new ObjectId(dealId),
          direction: body.direction,
          purpose: body.purpose,
          amount: body.amount,
          paymentDate: new Date(body.paymentDate),
          notes: typeof body.notes === "string"
            ? body.notes.trim().slice(0, 500)
            : "",
          createdAt: new Date()
        };

        const result = await db
          .collection("financial_payments")
          .insertOne(payment, { session });
        insertedPaymentId = result.insertedId;
      });

      if (dealMissing) {
        return res.status(404).json({
          status: "error",
          message: "Property deal not found"
        });
      }

      if (invalidPurposeForDeal) {
        return res.status(400).json({
          status: "error",
          message: "Payment purpose or direction does not match this deal type"
        });
      }

      if (balanceExceeded) {
        return res.status(400).json({
          status: "error",
          message: "This payment exceeds the remaining balance for this purpose."
        });
      }

      return res.status(201).json({
        status: "ok",
        message: "Payment recorded successfully",
        id: insertedPaymentId
      });
    } catch (error) {
      console.error("Payment recording failed:", error.message);
      return res.status(500).json({
        status: "error",
        message: "Unable to record payment"
      });
    } finally {
      await session.endSession();
    }
  }
);

app.get(
  "/api/admin/financial-deals/:dealId/payments",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const { dealId } = req.params;

      if (!ObjectId.isValid(dealId)) {
        return res.status(400).json({
          status: "error",
          message: "Invalid property deal ID"
        });
      }

      const payments = await db
        .collection("financial_payments")
        .find({
          dealId: new ObjectId(dealId)
        })
        .sort({ paymentDate: -1, createdAt: -1 })
        .toArray();

      res.json({
        status: "ok",
        count: payments.length,
        payments
      });
    } catch (error) {
      console.error("Payment history load failed:", error.message);

      res.status(500).json({
        status: "error",
        message: "Unable to load payment history"
      });
    }
  }
);


app.post("/api/mpesa/callback", async (req, res) => {
  const callback = req.body?.Body?.stkCallback;

  if (!callback?.CheckoutRequestID) {
    return res.status(400).json({
      ResultCode: 1,
      ResultDesc: "Invalid callback"
    });
  }

  const checkoutId = String(callback.CheckoutRequestID);
  const resultCode = Number(callback.ResultCode);

  try {
    if (!db || !mongoClient) {
      return res.status(503).json({
        ResultCode: 1,
        ResultDesc: "Database unavailable"
      });
    }

    const requests = db.collection("mpesa_stk_requests");

    // Find the request created when the STK prompt was initiated.
    const existingRequest = await requests.findOne({
      checkoutRequestId: checkoutId
    });

    if (!existingRequest) {
      // Retain unmatched callbacks for investigation and recovery.
      await db.collection("mpesa_callback_events").updateOne(
        { checkoutRequestId: checkoutId },
        {
          $setOnInsert: {
            checkoutRequestId: checkoutId,
            callback: req.body,
            status: "unmatched",
            receivedAt: new Date()
          }
        },
        { upsert: true }
      );

      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Callback retained for investigation"
      });
    }

    // Never change a completed payment because of a repeated callback.
    if (existingRequest.status === "completed") {
      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Callback already processed"
      });
    }

    // Failed or cancelled prompts are not financial payments.
    if (resultCode !== 0) {
      await requests.updateOne(
        {
          _id: existingRequest._id,
          status: { $in: ["pending", "verification_required"] }
        },
        {
          $set: {
            status: "failed",
            resultCode: callback.ResultCode,
            resultDescription: String(
              callback.ResultDesc || "Payment unsuccessful"
            ).slice(0, 300),
            callbackReceivedAt: new Date(),
            updatedAt: new Date()
          }
        }
      );
            if (
        existingRequest.purpose === "short_stay_deposit" &&
        existingRequest.reservationId
      ) {
        await db.collection("reservations").updateOne(
          {
            _id: existingRequest.reservationId,
            status: "approved_awaiting_payment",
            paymentStatus: "stk_pending"
          },
          {
            $set: {
              paymentStatus: "awaiting_deposit",
              updatedAt: new Date()
            },
            $unset: {
              depositStkRequestId: ""
            }
          }
        );
      }

      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Callback processed"
      });
    }

    // Persist the callback BEFORE making the external query.
    // If Daraja is temporarily unavailable, the result is not lost.
    const savedCallback = await requests.updateOne(
      {
        _id: existingRequest._id,
        status: { $in: ["pending", "verification_required"] }
      },
      {
        $set: {
          status: "verification_required",
          callbackData: callback,
          callbackReceivedAt: new Date(),
          updatedAt: new Date()
        }
      }
    );

    if (!savedCallback.matchedCount) {
      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Request already being processed or finalized"
      });
    }

    let queryResult;

    try {
      queryResult = await queryMpesaStkStatus(checkoutId);
    } catch (error) {
      console.error("STK Query unavailable:", error.message);

      // The callback is persisted. Reconciliation must retry this request.
      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Callback saved for reconciliation"
      });
    }

    // Verify that the query response belongs to this checkout request
    // and explicitly reports a successful transaction.
    if (
      String(queryResult.CheckoutRequestID || "") !== checkoutId ||
      String(queryResult.ResponseCode) !== "0" ||
      String(queryResult.ResultCode) !== "0"
    ) {
      console.warn("STK transaction requires reconciliation:", {
        checkoutId,
        queryCheckoutId: queryResult.CheckoutRequestID,
        responseCode: queryResult.ResponseCode,
        resultCode: queryResult.ResultCode
      });

      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Callback saved for reconciliation"
      });
    }

    const items = callback.CallbackMetadata?.Item || [];
    const metadata = {};

    for (const item of items) {
      if (item.Name) metadata[item.Name] = item.Value;
    }

    const receipt = String(metadata.MpesaReceiptNumber || "");
    const callbackAmount = Number(metadata.Amount);
    const callbackPhone = String(metadata.PhoneNumber || "");

    if (
      !receipt ||
      !Number.isSafeInteger(callbackAmount) ||
      callbackAmount < 1 ||
      !callbackPhone
    ) {
      await requests.updateOne(
        {
          _id: existingRequest._id,
          status: "verification_required"
        },
        {
          $set: {
            status: "verification_error",
            updatedAt: new Date()
          }
        }
      );

      return res.status(200).json({
        ResultCode: 0,
        ResultDesc: "Callback requires investigation"
      });
    }

    const session = mongoClient.startSession();

    try {
      await session.withTransaction(async () => {
        const request = await requests.findOne(
          {
            _id: existingRequest._id,
            checkoutRequestId: checkoutId,
            status: "verification_required"
          },
          { session }
        );

        // A repeated callback or concurrent handler cannot record twice.
        if (!request) return;
         
if (
 !["resale_receipt", "tenant_rent", "short_stay_deposit"].includes(request.purpose) ||
  request.direction !== "received" ||
  request.amount !== callbackAmount ||
  request.phoneNumber !== callbackPhone ||
  (
    request.merchantRequestId &&
    String(callback.MerchantRequestID || "") !==
      String(request.merchantRequestId)
  ) ||
  (
    queryResult.MerchantRequestID &&
    request.merchantRequestId &&
    String(queryResult.MerchantRequestID) !==
      String(request.merchantRequestId)
  )
) {
  await requests.updateOne(
    { _id: request._id, status: "verification_required" },
    {
      $set: {
        status: "verification_error",
        updatedAt: new Date()
      }
    },
    { session }
  );
  return;
}

// Check both payment collections to prevent reuse of a receipt.
const financialPayments = db.collection("financial_payments");
const rentPayments = db.collection("rentPayments");
        const reservationPayments = db.collection("reservationPayments");

const duplicateFinancial = await financialPayments.findOne(
  { mpesaReceiptNumber: receipt },
  { session }
);

const duplicateRent = await rentPayments.findOne(
  { mpesaReceiptNumber: receipt },
  { session }
);
      const duplicateReservation = await reservationPayments.findOne(
  { mpesaReceiptNumber: receipt },
  { session }
);  

if (duplicateFinancial || duplicateRent || duplicateReservation) {
  await requests.updateOne(
    { _id: request._id, status: "verification_required" },
    {
      $set: {
        status: "duplicate_receipt",
        updatedAt: new Date()
      }
    },
    { session }
  );
  return;
}

// Convert Safaricom transaction date to Kenya local time.
const transactionDate = String(metadata.TransactionDate || "");
let paymentDate = new Date();

if (/^\d{14}$/.test(transactionDate)) {
  const iso =
    `${transactionDate.slice(0, 4)}-` +
    `${transactionDate.slice(4, 6)}-` +
    `${transactionDate.slice(6, 8)}T` +
    `${transactionDate.slice(8, 10)}:` +
    `${transactionDate.slice(10, 12)}:` +
    `${transactionDate.slice(12, 14)}+03:00`;

  const parsed = new Date(iso);

  if (!Number.isNaN(parsed.getTime())) {
    paymentDate = parsed;
  }
}

if (request.purpose === "resale_receipt") {
  // Preserve the existing resale payment process.
  const deals = db.collection("financial_deals");

  const deal = await deals.findOne(
    { _id: request.dealId },
    { session }
  );

  if (!deal || deal.transactionType !== "resale") {
    await requests.updateOne(
      { _id: request._id, status: "verification_required" },
      {
        $set: {
          status: "verification_error",
          updatedAt: new Date()
        }
      },
      { session }
    );
    return;
  }

  const allowedTotal = Number(deal.transactionAmount) || 0;
  const legacyReceived = Number(deal.paymentReceived) || 0;

  const updateResult = await deals.updateOne(
    {
      _id: request.dealId,
      $expr: {
        $lte: [
          {
            $add: [
              { $ifNull: ["$resaleReceivedTotal", 0] },
              legacyReceived,
              request.amount
            ]
          },
          allowedTotal
        ]
      }
    },
    {
      $inc: { resaleReceivedTotal: request.amount },
      $set: { updatedAt: new Date() }
    },
    { session }
  );

  if (!updateResult.matchedCount) {
    await requests.updateOne(
      { _id: request._id, status: "verification_required" },
      {
        $set: {
          status: "balance_exceeded",
          updatedAt: new Date()
        }
      },
      { session }
    );
    return;
  }

  await financialPayments.insertOne(
    {
      dealId: request.dealId,
      direction: "received",
      purpose: "resale_receipt",
      amount: request.amount,
      paymentDate,
      notes: `M-Pesa receipt ${receipt}`,
      paymentMethod: "mpesa",
      mpesaReceiptNumber: receipt,
      mpesaCheckoutRequestId: checkoutId,
      createdAt: new Date()
    },
    { session }
  );

} else if (request.purpose === "tenant_rent") {
  // Verify the invoice still belongs to the tenant who initiated payment.
  const invoices = db.collection("rentInvoices");

  const invoice = await invoices.findOne(
    {
      _id: request.invoiceId,
      tenantId: request.tenantId
    },
    { session }
  );

  if (!invoice) {
    await requests.updateOne(
      { _id: request._id, status: "verification_required" },
      {
        $set: {
          status: "verification_error",
          updatedAt: new Date()
        }
      },
      { session }
    );
    return;
  }

  const balance = Number(invoice.balance);

  if (!Number.isFinite(balance) || balance < request.amount) {
    await requests.updateOne(
      { _id: request._id, status: "verification_required" },
      {
        $set: {
          status: "balance_exceeded",
          updatedAt: new Date()
        }
      },
      { session }
    );
    return;
  }

  const amountPaid = Number(invoice.amountPaid || 0) + request.amount;

  const remainingBalance = Math.round(
    (balance - request.amount + Number.EPSILON) * 100
  ) / 100;

  // Update invoice only if its balance has not changed.
  const invoiceUpdate = await invoices.updateOne(
    {
      _id: invoice._id,
      tenantId: request.tenantId,
      balance: invoice.balance
    },
    {
      $set: {
        amountPaid,
        balance: remainingBalance,
        paymentStatus: remainingBalance === 0
          ? "paid"
          : "partially_paid",
        updatedAt: new Date()
      }
    },
    { session }
  );

  if (!invoiceUpdate.matchedCount) {
    throw new Error("RENT_INVOICE_UPDATE_CONFLICT");
  }

  // Record the confirmed M-Pesa rent payment.
  await rentPayments.insertOne(
    {
      invoiceId: invoice._id,
      tenantId: request.tenantId,
      landlordId: invoice.landlordId,
      propertyId: invoice.propertyId,
      amount: request.amount,
      paymentDate,
      paymentMethod: "mpesa",
      paymentReference: `MPESA-${receipt}`,
      mpesaReceiptNumber: receipt,
      mpesaCheckoutRequestId: checkoutId,
      notes: `M-Pesa receipt ${receipt}`,
      recordedByRole: "tenant",
      createdAt: new Date()
    },
    { session }
  );
  } else if (request.purpose === "short_stay_deposit") {
  const reservations = db.collection("reservations");

  const reservation = await reservations.findOne(
    {
      _id: request.reservationId
    },
    { session }
  );

  if (
    !reservation ||
    reservation.status !== "approved_awaiting_payment" ||
    !["awaiting_deposit", "stk_pending"].includes(
      reservation.paymentStatus
    ) ||
    Number(reservation.depositAmount) !== request.amount
  ) {
    await requests.updateOne(
      {
        _id: request._id,
        status: "verification_required"
      },
      {
        $set: {
          status: "verification_error",
          updatedAt: new Date()
        }
      },
      { session }
    );
    return;
  }

  const reservationUpdate = await reservations.updateOne(
    {
      _id: reservation._id,
      status: "approved_awaiting_payment",
      paymentStatus: reservation.paymentStatus,
      depositAmount: request.amount
    },
    {
      $set: {
        status: "confirmed",
        paymentStatus: "partially_paid",
        depositPaidAmount: request.amount,
        depositMpesaReceiptNumber: receipt,
        depositPaidAt: paymentDate,
        updatedAt: new Date()
      }
    },
    { session }
  );

  if (!reservationUpdate.matchedCount) {
    throw new Error("RESERVATION_DEPOSIT_UPDATE_CONFLICT");
  }

  await reservationPayments.insertOne(
    {
      reservationId: reservation._id,
      propertyId: reservation.propertyId,
      amount: request.amount,
      purpose: "short_stay_deposit",
      paymentMethod: "mpesa",
      paymentDate,
      mpesaReceiptNumber: receipt,
      mpesaCheckoutRequestId: checkoutId,
      phoneNumber: request.phoneNumber,
      createdAt: new Date()
    },
    { session }
  );



   
}   

// Mark the STK request completed only after the payment record is saved.
await requests.updateOne(
  { _id: request._id, status: "verification_required" },
  {
    $set: {
      status: "completed",
      mpesaReceiptNumber: receipt,
      completedAt: new Date(),
      updatedAt: new Date()
    },
    $unset: { callbackData: "" }
  },
  { session }
);

      });
    } catch (error) {
     if (
  error.code === 11000 &&
  (
    error.keyPattern?.mpesaReceiptNumber ||
    error.message?.includes("uniq_mpesa_receipt_number") ||
    error.message?.includes("uniq_rent_mpesa_receipt_number") ||
    error.message?.includes("uniq_reservation_mpesa_receipt_number")
  )
) {
        // Unique receipt index protects against concurrent duplicate receipts.
        await requests.updateOne(
          {
            _id: existingRequest._id,
            status: "verification_required"
          },
          {
            $set: {
              status: "duplicate_receipt",
              updatedAt: new Date()
            }
          }
        );

        return res.status(200).json({
          ResultCode: 0,
          ResultDesc: "Duplicate receipt retained for investigation"
        });
      }

      throw error;
    } finally {
      await session.endSession();
    }

    return res.status(200).json({
      ResultCode: 0,
      ResultDesc: "Callback processed"
    });
  } catch (error) {
    console.error("M-Pesa callback processing failed:", error.message);

    return res.status(500).json({
      ResultCode: 1,
      ResultDesc: "Callback processing failed"
    });
  }
});

app.get(
  "/api/admin/mpesa/reconciliation",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      const requests = await db
        .collection("mpesa_stk_requests")
        .find({
          status: {
            $in: [
              "verification_required",
              "verification_error",
              "balance_exceeded",
              "duplicate_receipt",
              "initiation_error"
            ]
          }
        })
        .project({
          dealId: 1,
          amount: 1,
          phoneNumber: 1,
          purpose: 1,
          direction: 1,
          status: 1,
          checkoutRequestId: 1,
          merchantRequestId: 1,
          mpesaReceiptNumber: 1,
          resultCode: 1,
          resultDescription: 1,
          createdAt: 1,
          updatedAt: 1,
          callbackReceivedAt: 1
        })
        .sort({ updatedAt: -1 })
        .limit(100)
        .toArray();

      return res.json({
        status: "ok",
        count: requests.length,
        requests
      });
    } catch (error) {
      console.error("M-Pesa reconciliation load failed:", error.message);

      return res.status(500).json({
        status: "error",
        message: "Unable to load reconciliation requests"
      });
    }
  }
);

app.post(
  "/api/admin/mpesa/reconciliation/retry",
  requireAdmin,
  async (req, res) => {
    try {
      if (!db) {
        return res.status(503).json({
          status: "error",
          message: "Database not connected"
        });
      }

      if (!MPESA_CALLBACK_URL) {
        return res.status(503).json({
          status: "error",
          message: "M-Pesa callback URL is not configured"
        });
      }

      // Only retry callbacks already saved for verification.
      const savedRequests = await db
        .collection("mpesa_stk_requests")
        .find({
          status: "verification_required",
          checkoutRequestId: { $type: "string" },
          callbackData: { $exists: true }
        })
        .sort({ updatedAt: 1 })
        .limit(20)
        .project({
          checkoutRequestId: 1,
          callbackData: 1
        })
        .toArray();

      const results = [];

      for (const request of savedRequests) {
        try {
          // Re-submit the saved callback to the existing handler.
          // This does not create a new STK Push.
          const response = await fetch(MPESA_CALLBACK_URL, {
            method: "POST",
            headers: {
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              Body: {
                stkCallback: request.callbackData
              }
            }),
            signal: AbortSignal.timeout(30000)
          });

          const currentRequest = await db
  .collection("mpesa_stk_requests")
  .findOne(
    { _id: request._id },
    {
      projection: {
        status: 1,
        mpesaReceiptNumber: 1
      }
    }
  );

results.push({
  checkoutRequestId: request.checkoutRequestId,
  httpStatus: response.status,
  callbackAccepted: response.ok,
  requestStatus: currentRequest?.status || "not_found",
  completed: currentRequest?.status === "completed"
});
        } catch (error) {
          console.error(
            "M-Pesa reconciliation retry failed:",
            request.checkoutRequestId,
            error.message
          );

          results.push({
            checkoutRequestId: request.checkoutRequestId,
            accepted: false,
            message: "Retry failed; request remains for investigation"
          });
        }
      }

      return res.json({
        status: "ok",
        attempted: results.length,
        results
      });
    } catch (error) {
      console.error(
        "M-Pesa reconciliation retry endpoint failed:",
        error.message
      );

      return res.status(500).json({
        status: "error",
        message: "Unable to retry M-Pesa reconciliation"
      });
    }
  }
);

async function startServer() {
  if (!MONGODB_URI) {
    throw new Error("MONGODB_URI environment variable is missing.");
  }

  mongoClient = new MongoClient(MONGODB_URI, {
  serverSelectionTimeoutMS: 15000,
  connectTimeoutMS: 15000, 
  family: 4
});

console.log("Connecting to MongoDB Atlas...");
console.log("MongoDB driver version:", require("mongodb/package.json").version);
console.log("Starting secure MongoDB connection...");
await mongoClient.connect();

console.log("MongoDB Atlas connection established.");

  db = mongoClient.db(DB_NAME);
  
  await db.collection("admin_login_attempts").createIndex(
    { expiresAt: 1 },
    {
      expireAfterSeconds: 0,
      name: "ttl_admin_login_attempts"
    }
  );

  await db.collection("financial_payments").createIndex(
  { mpesaReceiptNumber: 1 },
  {
    unique: true,
    sparse: true,
    name: "uniq_mpesa_receipt_number"
  }
);
    await db.collection("landlords").createIndex(
    { email: 1 },
    {
      unique: true,
      name: "uniq_landlord_email"
    }
  );
  await db.collection("tenants").createIndex(
  {
    propertyId: 1,
    status: 1
  },
  {
    name: "tenant_property_status"
  }
);
  await db.collection("rentIncreaseRequests").createIndex(
  {
    tenantId: 1,
    status: 1
  },
  {
    name: "rent_increase_tenant_status"
  }
);
  await db.collection("rentSchedules").createIndex(
  {
    tenantId: 1,
    effectiveDate: 1
  },
  {
    name: "rent_schedule_effective_date"
  }
);
  await db.collection("rentInvoices").createIndex(
  {
    tenantId: 1,
    billingYear: 1,
    billingMonth: 1
  },
  {
    unique: true,
    name: "unique_tenant_monthly_invoice"
  }
);
  await db.collection("rentPayments").createIndex(
  {
    invoiceId: 1,
    paymentDate: 1
  },
  {
    name: "rent_payment_invoice_date"
  }
);
  
await db.collection("rentPayments").createIndex(
  { mpesaReceiptNumber: 1 },
  {
    unique: true,
    sparse: true,
    name: "uniq_rent_mpesa_receipt_number"
  }
);
  
await db.collection("reservationPayments").createIndex(
  { mpesaReceiptNumber: 1 },
  {
    unique: true,
    sparse: true,
    name: "uniq_reservation_mpesa_receipt_number"
  }
);

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`HALWEK API listening on port ${PORT}`);
  });
}

startServer().catch((error) => {
  console.error("Server startup failed:", error);
  console.error("Underlying cause:", error.cause);
  process.exit(1);
});
