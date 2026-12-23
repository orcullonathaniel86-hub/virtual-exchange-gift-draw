const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");

const app = express();
const db = new Database(process.env.DB_FILE || "exchange-gift.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL,
 name TEXT NOT NULL, admin_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS participants (
 id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
 name TEXT NOT NULL, pin_hash TEXT NOT NULL, recipient_id INTEGER REFERENCES participants(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(event_id,name)
);
CREATE INDEX IF NOT EXISTS idx_participants_event ON participants(event_id);
`);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  name: "gift.sid", secret: process.env.SESSION_SECRET || "change-this-session-secret-before-deploying",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8*60*60*1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const clean = s => String(s || "").trim();
const code = () => crypto.randomBytes(4).toString("hex").toUpperCase();
const fail = (res, status, message) => res.status(status).json({ error: message });
const eventByCode = c => db.prepare("SELECT * FROM events WHERE code=?").get(clean(c).toUpperCase());
const isAdmin = (req, eventId) => req.session.role === "admin" && req.session.eventId === eventId;
const isMember = (req, eventId) => req.session.role === "member" && req.session.eventId === eventId;

app.post("/api/events", async (req,res) => {
  const name = clean(req.body.name), password = String(req.body.adminPassword || "");
  if (name.length < 2 || name.length > 80) return fail(res,400,"Event name must be 2–80 characters.");
  if (password.length < 6 || password.length > 100) return fail(res,400,"Admin password must be at least 6 characters.");
  let eventCode;
  do { eventCode = code(); } while (eventByCode(eventCode));
  const hash = await bcrypt.hash(password, 12);
  const info = db.prepare("INSERT INTO events(code,name,admin_hash) VALUES(?,?,?)").run(eventCode,name,hash);
  req.session.role="admin"; req.session.eventId=Number(info.lastInsertRowid);
  res.json({ code:eventCode, name });
});

app.post("/api/join", async (req,res) => {
  const ev = eventByCode(req.body.code);
  if (!ev) return fail(res,404,"We couldn't find that event. Check the event code.");
  if (ev.status !== "open") return fail(res,409,"Registration is closed for this event.");
  const name = clean(req.body.name), pin = String(req.body.pin || "");
  if (name.length < 2 || name.length > 60) return fail(res,400,"Name must be 2–60 characters.");
  if (!/^\d{4,8}$/.test(pin)) return fail(res,400,"Choose a 4–8 digit PIN.");
  try {
    const hash = await bcrypt.hash(pin,12);
    db.prepare("INSERT INTO participants(event_id,name,pin_hash) VALUES(?,?,?)").run(ev.id,name,hash);
    req.session.role="member"; req.session.eventId=ev.id;
    req.session.participantName=name;
    res.json({ event:ev.name, name });
  } catch(e) {
    if (String(e).includes("UNIQUE")) return fail(res,409,"That name is already registered in this event.");
    throw e;
  }
});

app.post("/api/login", async (req,res) => {
  const ev = eventByCode(req.body.code);
  if (!ev) return fail(res,404,"We couldn't find that event. Check the event code.");
  const name=clean(req.body.name), pin=String(req.body.pin||"");
  const p=db.prepare("SELECT * FROM participants WHERE event_id=? AND name=?").get(ev.id,name);
  if (!p || !(await bcrypt.compare(pin,p.pin_hash))) return fail(res,401,"Name or PIN is incorrect.");
  req.session.role="member"; req.session.eventId=ev.id; req.session.participantName=p.name;
  res.json({ event:ev.name, name:p.name });
});

app.post("/api/admin-login", async (req,res) => {
  const ev=eventByCode(req.body.code);
  if (!ev || !(await bcrypt.compare(String(req.body.password||""),ev.admin_hash))) return fail(res,401,"Event code or admin password is incorrect.");
  req.session.role="admin"; req.session.eventId=ev.id; req.session.participantName=null;
  res.json({ event:ev.name, code:ev.code });
});

app.get("/api/me", (req,res) => {
  if (!req.session.eventId) return res.json({ loggedIn:false });
  const ev=db.prepare("SELECT code,name,status FROM events WHERE id=?").get(req.session.eventId);
  if (!ev) return res.json({loggedIn:false});
  if (req.session.role==="admin") {
    const people=db.prepare("SELECT id,name,recipient_id FROM participants WHERE event_id=? ORDER BY name COLLATE NOCASE").all(req.session.eventId);
    return res.json({loggedIn:true,role:"admin",event:ev,participants:people});
  }
  const p=db.prepare("SELECT id,name,recipient_id FROM participants WHERE event_id=? AND name=?").get(req.session.eventId,req.session.participantName);
  if (!p) return res.json({loggedIn:false});
  const recipient=p.recipient_id ? db.prepare("SELECT name FROM participants WHERE id=?").get(p.recipient_id) : null;
  res.json({loggedIn:true,role:"member",event:ev,name:p.name,drawn:!!p.recipient_id,recipient:recipient?.name||null});
});

app.post("/api/draw", (req,res) => {
  const id=req.session.eventId;
  if (!id || !isAdmin(req,id)) return fail(res,403,"Only the event organizer can start the draw.");
  const ev=db.prepare("SELECT * FROM events WHERE id=?").get(id);
  if (ev.status==="drawn") return fail(res,409,"The draw has already been completed.");
  const people=db.prepare("SELECT id FROM participants WHERE event_id=?").all(id);
  if (people.length<2) return fail(res,400,"At least two participants are needed.");
  // Fisher–Yates shuffle; retry until nobody is assigned to themselves.
  let recipients, attempts=0;
  do {
    recipients=people.map(p=>p.id);
    for(let i=recipients.length-1;i>0;i--){const j=crypto.randomInt(i+1);[recipients[i],recipients[j]]=[recipients[j],recipients[i]];}
    attempts++;
  } while(recipients.some((v,i)=>v===people[i].id) && attempts<1000);
  if(recipients.some((v,i)=>v===people[i].id)) return fail(res,500,"Could not create a valid draw. Please try again.");
  const update=db.prepare("UPDATE participants SET recipient_id=? WHERE id=? AND event_id=?");
  const tx=db.transaction(()=>{people.forEach((p,i)=>update.run(recipients[i],p.id,id));db.prepare("UPDATE events SET status='drawn' WHERE id=?").run(id);});
  tx();
  res.json({ok:true,message:"The draw is complete. Each participant can now reveal their own recipient."});
});

app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Something went wrong. Please try again."});});

const port=process.env.PORT||3000;
app.listen(port,()=>console.log(`Gift draw app running on http://localhost:${port}`));
