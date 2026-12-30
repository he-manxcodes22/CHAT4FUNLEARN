import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { io, Socket } from "socket.io-client";
import { Heart, LockKeyhole, LogOut, Send, ShieldCheck, Sparkles } from "lucide-react";
import { createIdentity, decryptEnvelope, EncryptedPrivateKey, Envelope, encryptForMembers, keyFingerprint, unlockIdentity } from "./crypto";

type User = { id: string; username: string; publicKey: string; encryptedPrivateKey: EncryptedPrivateKey };
type Member = { id: string; username: string; publicKey: string };
type Message = {
  _id: string;
  senderId: string;
  createdAt: string;
  envelopes: Envelope[];
  readBy?: string[];
  reactions?: Array<{ userId: string; emoji: string }>;
  text?: string;
};
type Pairing = { pairingId: string; members: Member[] };
type ApiResult<T> = { error?: string } & T;
const reactionOptions = ["❤️", "🥰", "😂", "🔥", "✨"];

async function api<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  const response = await fetch(path, {
    credentials: "include",
    ...init,
    headers: { "Content-Type": "application/json", ...init?.headers },
  });
  const result = response.status === 204 ? {} : await response.json();
  if (!response.ok) throw new Error(result.error ?? "Request failed.");
  return result as ApiResult<T>;
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [privateKey, setPrivateKey] = useState<CryptoKey | null>(null);
  const [pairing, setPairing] = useState<Pairing | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [online, setOnline] = useState(false);
  const [typing, setTyping] = useState(false);
  const [partnerFingerprint, setPartnerFingerprint] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const socketRef = useRef<Socket | null>(null);
  const messagesRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api<{ user: User }>("/api/auth/me")
      .then(({ user: current }) => setUser(current))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!user || !privateKey) return;
    let active = true;
    api<Pairing>("/api/pairing")
      .then(async (result) => {
        if (!active) return;
        setPairing(result);
        const history = await api<{ messages: Message[] }>("/api/messages");
        const decoded = await Promise.all(history.messages.map((message) => decodeMessage(message, result, user, privateKey)));
        if (active) setMessages(decoded);
      })
      .catch((cause: Error) => setError(cause.message));
    const socket = io({ withCredentials: true, autoConnect: false });
    socketRef.current = socket;
    socket.on("connect_error", () => setError("The live connection could not be established."));
    socket.on("presence:changed", ({ userId, online: isOnline }: { userId: string; online: boolean }) => {
      if (userId !== user.id) {
        setOnline(isOnline);
        if (isOnline) {
          api<Pairing>("/api/pairing").then(setPairing).catch((cause: Error) => setError(cause.message));
        }
      }
    });
    socket.on("typing:changed", ({ userId, active: isTyping }: { userId: string; active: boolean }) => {
      if (userId !== user.id) setTyping(isTyping);
    });
    socket.on("message:read", ({ messageId, userId: readerId }: { messageId: string; userId: string }) => {
      setMessages((existing) => existing.map((message) => message._id === messageId
        ? { ...message, readBy: [...new Set([...(message.readBy ?? []), readerId])] }
        : message));
    });
    socket.on("message:reaction", ({ messageId, reactions }: { messageId: string; reactions: NonNullable<Message["reactions"]> }) => {
      setMessages((existing) => existing.map((message) => message._id === messageId ? { ...message, reactions } : message));
    });
    socket.on("message:new", async (message: Message) => {
      if (!active) return;
      try {
        const currentPairing = await api<Pairing>("/api/pairing");
        const decoded = await decodeMessage(message, currentPairing, user, privateKey);
        if (active) setMessages((existing) => existing.some((item) => item._id === decoded._id) ? existing : [...existing, decoded]);
      } catch {
        setError("A received message could not be decrypted.");
      }
    });
    socket.connect();
    return () => {
      active = false;
      socket.disconnect();
      socketRef.current = null;
    };
  }, [user, privateKey]);

  useEffect(() => {
    messagesRef.current?.scrollTo({ top: messagesRef.current.scrollHeight, behavior: "smooth" });
  }, [messages]);

  const partner = useMemo(() => pairing?.members.find((member) => member.id !== user?.id), [pairing, user]);
  useEffect(() => {
    if (!user || !partner) return;
    messages.filter((message) => message.senderId !== user.id && !message.readBy?.includes(user.id))
      .forEach((message) => {
        api<{ messageId: string; readBy: string[] }>(`/api/messages/${message._id}/read`, { method: "POST" })
          .then(({ readBy }) => setMessages((existing) => existing.map((item) => item._id === message._id ? { ...item, readBy } : item)))
          .catch(() => setError("A read receipt could not be saved."));
      });
  }, [messages, partner, user]);
  useEffect(() => {
    let active = true;
    if (!partner) {
      setPartnerFingerprint("");
      return;
    }
    keyFingerprint(partner.publicKey).then((fingerprint) => {
      if (active) setPartnerFingerprint(fingerprint);
    }).catch(() => {
      if (active) setPartnerFingerprint("unavailable");
    });
    return () => { active = false; };
  }, [partner]);

  async function submitAuth(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);
    const data = new FormData(event.currentTarget);
    const mode = String(data.get("mode"));
    const password = String(data.get("password"));
    try {
      let payload: Record<string, unknown> = {
        username: String(data.get("username")),
        password,
      };
      if (mode === "register") {
        Object.assign(payload, await createIdentity(password));
        const invitation = String(data.get("invitation") ?? "").trim();
        const bootstrapSecret = String(data.get("bootstrapSecret") ?? "").trim();
        if (invitation) payload.invitation = invitation;
        if (bootstrapSecret) payload.bootstrapSecret = bootstrapSecret;
      }
      const result = await api<{ user: User }>("/api/auth/" + mode, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setPrivateKey(await unlockIdentity(password, result.user.encryptedPrivateKey));
      setUser(result.user);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to authenticate.");
    } finally {
      setBusy(false);
    }
  }

  async function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user || !privateKey || !pairing || !partner) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const text = String(data.get("text") ?? "").trim();
    if (!text) return;
    setError("");
    try {
      const envelopes = await encryptForMembers(text, privateKey, pairing.members, pairing.pairingId);
      const { message } = await api<{ message: Message }>("/api/messages", {
        method: "POST",
        body: JSON.stringify({ envelopes }),
      });
      setMessages((existing) => existing.some((item) => item._id === message._id) ? existing : [...existing, { ...message, text }]);
      form.reset();
      socketRef.current?.emit("typing:set", false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Message could not be sent.");
    }
  }

  async function logout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
      socketRef.current?.disconnect();
      setUser(null);
      setPrivateKey(null);
      setPairing(null);
      setMessages([]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Logout failed.");
    }
  }

  async function createInvite() {
    try {
      const { invitation } = await api<{ invitation: string }>("/api/invitations", { method: "POST" });
      await navigator.clipboard.writeText(invitation);
      window.alert("One-use invitation copied. Share it through a trusted channel.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not create an invitation.");
    }
  }

  async function toggleReaction(messageId: string, emoji: string) {
    try {
      const { reactions } = await api<{ reactions: NonNullable<Message["reactions"]> }>(`/api/messages/${messageId}/reactions`, {
        method: "POST",
        body: JSON.stringify({ emoji }),
      });
      setMessages((existing) => existing.map((message) => message._id === messageId ? { ...message, reactions } : message));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Reaction could not be saved.");
    }
  }

  if (!user || !privateKey) {
    return (
      <main className="auth-page">
        <div className="ambient ambient-one" /><div className="ambient ambient-two" />
        <section className="auth-card">
          <div className="brand-mark"><Heart size={20} fill="currentColor" /></div>
          <span className="eyebrow">A PRIVATE SPACE FOR TWO</span>
          <h1>Just us<span>.</span></h1>
          <p className="auth-intro">A little corner of the world, made only for you two.</p>
          <div className="encryption-note"><LockKeyhole size={15} /> Messages are encrypted on your device</div>
          <form onSubmit={submitAuth} className="auth-form">
            <label>Username<input name="username" minLength={3} maxLength={32} autoComplete="username" required /></label>
            <label>Password<input name="password" type="password" minLength={authMode === "register" ? 12 : 1} maxLength={128} autoComplete={authMode === "register" ? "new-password" : "current-password"} required /></label>
            <label>Mode<select name="mode" value={authMode} onChange={(event) => setAuthMode(event.target.value as "login" | "register")}><option value="login">Sign in</option><option value="register">Create account</option></select></label>
            {authMode === "register" && <>
              <label>Invitation code <span className="optional">(for your partner)</span><input name="invitation" autoComplete="off" /></label>
              <label>First account bootstrap secret <span className="optional">(owner only)</span><input name="bootstrapSecret" type="password" autoComplete="off" /></label>
            </>}
            <button className="primary-button" disabled={busy}>{busy ? "One moment…" : "Continue"} <Sparkles size={16} /></button>
          </form>
          {error && <p className="error-message" role="alert">{error}</p>}
          <p className="fine-print"><ShieldCheck size={14} /> Your private key is encrypted before it leaves this device.</p>
        </section>
      </main>
    );
  }

  return (
    <main className="chat-shell">
      <aside className="side-rail">
        <div className="brand-mark small"><Heart size={17} fill="currentColor" /></div>
        <div className="rail-spacer" />
        <button className="icon-button" aria-label="Log out" onClick={logout}><LogOut size={18} /></button>
      </aside>
      <section className="chat-panel">
        <header className="chat-header">
          <div className="avatar">{partner?.username.slice(0, 1).toUpperCase() ?? "♡"}<span className={online ? "status-dot online" : "status-dot"} /></div>
          <div className="person-info"><strong>{partner?.username ?? "Your person"}</strong><span>{partner ? (online ? "here with you" : "your private space") : "waiting for your invitation"}{partnerFingerprint && <span className="fingerprint">key: {partnerFingerprint} · verify with your partner</span>}</span></div>
          {!partner && <button className="subtle-button" onClick={createInvite}>Invite your person</button>}
          <span className="encrypted-pill"><LockKeyhole size={13} /> end-to-end encrypted</span>
        </header>
        <div className="message-list" ref={messagesRef}>
          <div className="day-divider"><span>YOUR LITTLE CORNER</span></div>
          {!partner && <div className="empty-state"><div className="empty-heart"><Heart size={25} /></div><h2>One more heart to go.</h2><p>Create a private invitation and share it with your person.</p><button className="primary-button compact" onClick={createInvite}>Create invitation <Sparkles size={15} /></button></div>}
          {partner && messages.length === 0 && <div className="empty-state"><div className="empty-heart"><Heart size={25} /></div><h2>A space for the little things.</h2><p>Send the first message whenever it feels right.</p></div>}
          {messages.map((message) => (
            <article key={message._id} className={`message-row ${message.senderId === user.id ? "mine" : ""}`}>
              <div className="message-content">
                <div className="bubble">{message.text}<time>{new Date(message.createdAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}{message.senderId === user.id && partner && <span className="read-status">{message.readBy?.includes(partner.id) ? " · read" : " · sent"}</span>}</time></div>
                <div className="reaction-bar">
                  {reactionOptions.map((emoji) => {
                    const count = message.reactions?.filter((reaction) => reaction.emoji === emoji).length ?? 0;
                    return <button key={emoji} type="button" className={count ? "reaction active" : "reaction"} aria-label={`React ${emoji}${count ? `, ${count} reactions` : ""}`} onClick={() => toggleReaction(message._id, emoji)}>{emoji}{count > 0 && <span>{count}</span>}</button>;
                  })}
                </div>
              </div>
            </article>
          ))}
          {typing && <div className="typing-indicator"><i /><i /><i /><span>typing a little something</span></div>}
        </div>
        {error && <p className="chat-error" role="alert">{error}</p>}
        <form className="composer" onSubmit={sendMessage}>
          <button type="button" className="composer-add" aria-label="Attachments are not available yet" title="Media sharing is not available yet">+</button>
          <input name="text" placeholder="Write something sweet…" maxLength={4000} autoComplete="off" disabled={!partner}
            onChange={(event) => socketRef.current?.emit("typing:set", event.currentTarget.value.length > 0)}
            onBlur={() => socketRef.current?.emit("typing:set", false)} />
          <button className="send-button" aria-label="Send message" disabled={!partner}><Send size={17} /></button>
        </form>
        <footer className="chat-footer"><span>only you two, always</span><span className="footer-heart">♥</span><span>protected with end-to-end encryption</span></footer>
      </section>
    </main>
  );
}

async function decodeMessage(message: Message, pairing: Pairing, user: User, privateKey: CryptoKey): Promise<Message> {
  const ownEnvelope = message.envelopes.find((envelope) => envelope.recipientId === user.id);
  if (!ownEnvelope) throw new Error("The message has no envelope for this account.");
  const sender = pairing.members.find((member) => member.id === message.senderId);
  if (!sender) throw new Error("The message sender is not in this pairing.");
  const text = await decryptEnvelope(ownEnvelope, privateKey, sender.publicKey, pairing.pairingId);
  return { ...message, text };
}
