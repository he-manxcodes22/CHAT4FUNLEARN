import "dotenv/config";
import crypto from "node:crypto";
import http from "node:http";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import session from "express-session";
import MongoStore from "connect-mongo";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import { rateLimit } from "express-rate-limit";
import { Server } from "socket.io";
import { z } from "zod";
import { Invitation, Message, Pairing, User } from "./models.js";

const required = ["MONGODB_URI", "SESSION_SECRET", "CLIENT_ORIGIN"];
for (const name of required) {
  if (!process.env[name]) throw new Error(`Missing required environment variable: ${name}`);
}
if (process.env.SESSION_SECRET.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters.");

const parsedPort = z.coerce.number().int().min(1).max(65535).safeParse(process.env.PORT ?? "4000");
if (!parsedPort.success) throw new Error("PORT must be an integer between 1 and 65535.");
const port = parsedPort.data;
const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: process.env.CLIENT_ORIGIN, credentials: true } });
const sessionMiddleware = session({
  name: "love-chat.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({ mongoUrl: process.env.MONGODB_URI, ttl: 60 * 60 * 24 * 7 }),
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 24 * 7,
  },
});

app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN, credentials: true }));
app.use(express.json({ limit: "256kb" }));
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
app.use((req, res, next) => {
  const origin = req.get("origin");
  if (origin && origin !== process.env.CLIENT_ORIGIN) {
    return res.status(403).json({ error: "Request origin is not allowed." });
  }
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false });
const messageLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: "draft-7", legacyHeaders: false });
const interactionLimiter = rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: "draft-7", legacyHeaders: false });
const authRequired = async (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: "Authentication required." });
  try {
    const user = await User.findById(req.session.userId).select("username publicKey encryptedPrivateKey pairingId");
    if (!user) return res.status(401).json({ error: "Authentication required." });
    req.user = user;
    next();
  } catch (error) {
    next(error);
  }
};

const credentialsSchema = z.object({
  username: z.string().trim().min(3).max(32).regex(/^[a-zA-Z0-9_]+$/),
  password: z.string().min(12).max(128),
  publicKey: z.string().min(80).max(200),
  encryptedPrivateKey: z.object({
    ciphertext: z.string().min(32).max(512),
    iv: z.string().min(12).max(64),
    salt: z.string().min(16).max(64),
  }),
  invitation: z.string().min(32).max(128).optional(),
  bootstrapSecret: z.string().min(1).max(256).optional(),
});
const safeUser = (user) => ({
  id: user.id,
  username: user.username,
  publicKey: user.publicKey,
  encryptedPrivateKey: user.encryptedPrivateKey,
});
const hashToken = (token) => crypto.createHash("sha256").update(token).digest("hex");

app.get("/api/health", (_req, res) => res.json({ status: "ok" }));

app.post("/api/auth/register", authLimiter, async (req, res, next) => {
  try {
    const parsed = credentialsSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Invalid registration details." });
    const { username, password, publicKey, encryptedPrivateKey, invitation, bootstrapSecret } = parsed.data;
    if (await User.exists({ username: username.toLowerCase() })) {
      return res.status(409).json({ error: "That username is already taken." });
    }

    let pairing;
    let invitationRecord;
    if (invitation) {
      invitationRecord = await Invitation.findOneAndUpdate(
        { tokenHash: hashToken(invitation), consumedAt: null, expiresAt: { $gt: new Date() } },
        { $set: { consumedAt: new Date() } },
        { new: true }
      );
      if (!invitationRecord) return res.status(400).json({ error: "Invitation is invalid or expired." });
      pairing = await Pairing.findById(invitationRecord.pairingId);
      if (!pairing || pairing.members.length !== 1) return res.status(409).json({ error: "This pairing is no longer available." });
    } else {
      const hasPairing = await Pairing.exists({});
      const configured = process.env.BOOTSTRAP_SECRET;
      const supplied = bootstrapSecret ?? "";
      const suppliedBytes = Buffer.from(supplied);
      const configuredBytes = Buffer.from(configured ?? "");
      const matches = configured && suppliedBytes.length === configuredBytes.length &&
        crypto.timingSafeEqual(suppliedBytes, configuredBytes);
      if (hasPairing || !matches) {
        return res.status(400).json({ error: "A valid invitation is required." });
      }
    }

    const user = await User.create({
      username: username.toLowerCase(),
      passwordHash: await bcrypt.hash(password, 12),
      publicKey,
      encryptedPrivateKey,
    });

    if (pairing) {
      const updatedPairing = await Pairing.findOneAndUpdate(
        { _id: pairing.id, members: { $size: 1 } },
        { $addToSet: { members: user.id } },
        { new: true }
      );
      if (!updatedPairing) {
        await User.findByIdAndDelete(user.id);
        return res.status(409).json({ error: "This invitation has already been used." });
      }
      user.pairingId = updatedPairing.id;
      await user.save();
    } else {
      try {
        pairing = await Pairing.create({ members: [user.id] });
      } catch (error) {
        await User.findByIdAndDelete(user.id);
        if (error?.code === 11000) return res.status(409).json({ error: "Private account setup has already started." });
        throw error;
      }
      user.pairingId = pairing.id;
      await user.save();
    }

    req.session.regenerate((error) => {
      if (error) return next(error);
      req.session.userId = user.id;
      req.session.save((saveError) => {
        if (saveError) return next(saveError);
        res.status(201).json({ user: safeUser(user) });
      });
    });
  } catch (error) {
    if (error?.code === 11000) return res.status(409).json({ error: "That username is already taken." });
    next(error);
  }
});

app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  try {
    const parsed = z.object({ username: z.string().trim().min(3).max(32), password: z.string().min(1).max(128) }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Invalid login details." });
    const user = await User.findOne({ username: parsed.data.username.toLowerCase() })
      .select("+passwordHash username publicKey encryptedPrivateKey pairingId");
    if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) {
      return res.status(401).json({ error: "Username or password is incorrect." });
    }
    req.session.regenerate((error) => {
      if (error) return next(error);
      req.session.userId = user.id;
      req.session.save((saveError) => {
        if (saveError) return next(saveError);
        res.json({ user: safeUser(user) });
      });
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", authRequired, (req, res, next) => {
  req.session.destroy((error) => {
    if (error) return next(error);
    res.clearCookie("love-chat.sid", { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" });
    res.status(204).end();
  });
});
app.get("/api/auth/me", authRequired, (req, res) => res.json({ user: safeUser(req.user) }));

app.post("/api/invitations", authRequired, async (req, res, next) => {
  try {
    const pairing = await Pairing.findById(req.user.pairingId);
    if (!pairing || !pairing.members.some((id) => id.equals(req.user.id))) return res.status(403).json({ error: "Pairing access denied." });
    if (pairing.members.length !== 1) return res.status(409).json({ error: "This pairing already has two members." });
    const token = crypto.randomBytes(32).toString("base64url");
    await Invitation.create({ tokenHash: hashToken(token), pairingId: pairing.id, expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000) });
    res.status(201).json({ invitation: token, expiresIn: 86400 });
  } catch (error) {
    next(error);
  }
});

app.get("/api/pairing", authRequired, async (req, res, next) => {
  try {
    const pairing = await Pairing.findOne({ _id: req.user.pairingId, members: req.user.id }).populate("members", "username publicKey");
    if (!pairing) return res.status(404).json({ error: "Pairing not found." });
    res.json({
      pairingId: pairing.id,
      members: pairing.members.map((member) => ({ id: member.id, username: member.username, publicKey: member.publicKey })),
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/messages", authRequired, async (req, res, next) => {
  try {
    const after = req.query.after ? new Date(String(req.query.after)) : null;
    if (after && Number.isNaN(after.getTime())) return res.status(400).json({ error: "Invalid message cursor." });
    const filter = { pairingId: req.user.pairingId };
    if (after) filter.createdAt = { $gt: after };
    const messages = await Message.find(filter).sort({ createdAt: 1 }).limit(100).lean();
    res.json({ messages });
  } catch (error) {
    next(error);
  }
});

app.post("/api/messages", authRequired, messageLimiter, async (req, res, next) => {
  try {
    const schema = z.object({
      envelopes: z.array(z.object({
        recipientId: z.string().regex(/^[a-f\d]{24}$/i),
        iv: z.string().min(12).max(64),
        ciphertext: z.string().min(1).max(16_384),
      })).length(2),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Invalid encrypted message." });
    const pairing = await Pairing.findOne({ _id: req.user.pairingId, members: req.user.id });
    if (!pairing || pairing.members.length !== 2) return res.status(403).json({ error: "A complete private pairing is required." });
    const expected = new Set(pairing.members.map(String));
    const recipients = parsed.data.envelopes.map((item) => item.recipientId);
    if (new Set(recipients).size !== 2 || recipients.some((id) => !expected.has(id))) {
      return res.status(400).json({ error: "Message envelopes must target both pairing members." });
    }
    const message = await Message.create({
      pairingId: pairing.id,
      senderId: req.user.id,
      envelopes: parsed.data.envelopes,
    });
    const result = message.toObject();
    for (const id of pairing.members) io.to(`user:${id}`).emit("message:new", result);
    res.status(201).json({ message: result });
  } catch (error) {
    next(error);
  }
});

app.post("/api/messages/:messageId/read", authRequired, interactionLimiter, async (req, res, next) => {
  try {
    if (!/^[a-f\d]{24}$/i.test(req.params.messageId)) return res.status(400).json({ error: "Invalid message id." });
    const message = await Message.findOneAndUpdate(
      { _id: req.params.messageId, pairingId: req.user.pairingId, senderId: { $ne: req.user.id } },
      { $addToSet: { readBy: req.user.id } },
      { new: true, projection: { _id: 1, senderId: 1, readBy: 1 } }
    );
    if (!message) return res.status(404).json({ error: "Message not found." });
    io.to(`user:${message.senderId}`).emit("message:read", { messageId: message.id, userId: req.user.id });
    res.json({ messageId: message.id, readBy: message.readBy.map(String) });
  } catch (error) {
    next(error);
  }
});

app.post("/api/messages/:messageId/reactions", authRequired, interactionLimiter, async (req, res, next) => {
  try {
    if (!/^[a-f\d]{24}$/i.test(req.params.messageId)) return res.status(400).json({ error: "Invalid message id." });
    const parsed = z.object({ emoji: z.enum(["❤️", "🥰", "😂", "🔥", "✨"]) }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Unsupported reaction." });
    const message = await Message.findOne({ _id: req.params.messageId, pairingId: req.user.pairingId });
    if (!message) return res.status(404).json({ error: "Message not found." });
    const existingIndex = message.reactions.findIndex((reaction) =>
      reaction.userId.equals(req.user.id) && reaction.emoji === parsed.data.emoji
    );
    if (existingIndex >= 0) message.reactions.splice(existingIndex, 1);
    else message.reactions.push({ userId: req.user.id, emoji: parsed.data.emoji });
    await message.save();
    const reactions = message.reactions.map((reaction) => ({ userId: String(reaction.userId), emoji: reaction.emoji }));
    io.to(`pairing:${req.user.pairingId}`).emit("message:reaction", { messageId: message.id, reactions });
    res.json({ messageId: message.id, reactions });
  } catch (error) {
    next(error);
  }
});

const online = new Map();
io.use((socket, next) => {
  const userId = socket.request.session?.userId;
  if (!userId) return next(new Error("unauthorized"));
  socket.userId = String(userId);
  next();
});
io.on("connection", async (socket) => {
  const user = await User.findById(socket.userId).select("pairingId");
  if (!user?.pairingId) return socket.disconnect(true);
  socket.pairingId = String(user.pairingId);
  socket.join(`user:${socket.userId}`);
  socket.join(`pairing:${socket.pairingId}`);
  const count = online.get(socket.userId) ?? 0;
  online.set(socket.userId, count + 1);
  if (count === 0) io.to(`pairing:${socket.pairingId}`).emit("presence:changed", { userId: socket.userId, online: true });
  const pairing = await Pairing.findById(socket.pairingId).select("members");
  pairing?.members.forEach((memberId) => {
    if (String(memberId) !== socket.userId && online.has(String(memberId))) {
      socket.emit("presence:changed", { userId: String(memberId), online: true });
    }
  });

  socket.on("typing:set", async (active) => {
    if (typeof active !== "boolean") return;
    socket.to(`pairing:${socket.pairingId}`).emit("typing:changed", { userId: socket.userId, active });
  });
  socket.on("call:signal", async (payload) => {
    const parsed = z.object({
      targetId: z.string().regex(/^[a-f\d]{24}$/i),
      signal: z.object({ type: z.enum(["offer", "answer", "ice"]), data: z.unknown() }),
    }).safeParse(payload);
    if (!parsed.success) return;
    const allowed = await Pairing.exists({ _id: socket.pairingId, members: parsed.data.targetId });
    if (allowed) io.to(`user:${parsed.data.targetId}`).emit("call:signal", { senderId: socket.userId, signal: parsed.data.signal });
  });
  socket.on("disconnect", () => {
    socket.to(`pairing:${socket.pairingId}`).emit("typing:changed", { userId: socket.userId, active: false });
    const remaining = (online.get(socket.userId) ?? 1) - 1;
    if (remaining <= 0) {
      online.delete(socket.userId);
      io.to(`pairing:${socket.pairingId}`).emit("presence:changed", { userId: socket.userId, online: false });
    } else online.set(socket.userId, remaining);
  });
});

app.use((error, _req, res, _next) => {
  console.error(error);
  if (res.headersSent) return;
  res.status(500).json({ error: "An unexpected server error occurred." });
});

await mongoose.connect(process.env.MONGODB_URI);
await Promise.all([User.init(), Pairing.init(), Invitation.init(), Message.init()]);
server.listen(port, () => console.log(`LOVE-CHAT API listening on port ${port}`));
