import mongoose from "mongoose";

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, minlength: 3, maxlength: 32 },
    passwordHash: { type: String, required: true, select: false },
    publicKey: { type: String, required: true },
    encryptedPrivateKey: {
      ciphertext: { type: String, required: true },
      iv: { type: String, required: true },
      salt: { type: String, required: true },
    },
    pairingId: { type: mongoose.Schema.Types.ObjectId, ref: "Pairing", default: null },
  },
  { timestamps: true }
);

const pairingSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true, default: "private" },
    members: {
      type: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
      validate: [(members) => members.length <= 2, "A pairing cannot have more than two members."],
    },
  },
  { timestamps: true }
);

const invitationSchema = new mongoose.Schema(
  {
    tokenHash: { type: String, required: true, unique: true },
    pairingId: { type: mongoose.Schema.Types.ObjectId, ref: "Pairing", required: true },
    expiresAt: { type: Date, required: true },
    consumedAt: { type: Date, default: null },
  },
  { timestamps: true }
);
invitationSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const envelopeSchema = new mongoose.Schema(
  {
    recipientId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    iv: { type: String, required: true },
    ciphertext: { type: String, required: true },
  },
  { _id: false }
);

const messageSchema = new mongoose.Schema(
  {
    pairingId: { type: mongoose.Schema.Types.ObjectId, ref: "Pairing", required: true, index: true },
    senderId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    kind: { type: String, enum: ["text"], default: "text" },
    envelopes: { type: [envelopeSchema], required: true, validate: [(items) => items.length === 2, "Expected one envelope per pairing member."] },
    readBy: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    reactions: [{
      userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
      emoji: { type: String, required: true, maxlength: 8 },
    }],
  },
  { timestamps: true }
);
messageSchema.index({ pairingId: 1, createdAt: -1 });

export const User = mongoose.model("User", userSchema);
export const Pairing = mongoose.model("Pairing", pairingSchema);
export const Invitation = mongoose.model("Invitation", invitationSchema);
export const Message = mongoose.model("Message", messageSchema);
