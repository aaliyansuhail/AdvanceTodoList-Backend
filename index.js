/* eslint-disable */
const express = require('express');
const http = require('http');
const cors = require('cors');
const mongoose = require('mongoose');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const nodemailer = require('nodemailer');
require('dotenv').config();

// App setup
const app = express();
app.use(cors());
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: true,
    credentials: true,
  },
});

// Mongo connection
const { MONGO_URI, PORT } = process.env;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-env';
const JWT_EXPIRES_IN = '30d';
if (!MONGO_URI) {
  console.error('MONGO_URI is not set in .env');
  process.exit(1);
}

mongoose.set('strictQuery', true);
mongoose
  .connect(MONGO_URI)
  .then(() => console.log('Connected to MongoDB'))
  .catch((err) => {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  });

// Helpers
const hashPassword = (password, salt) =>
  new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, 100000, 64, 'sha512', (err, derivedKey) => {
      if (err) return reject(err);
      resolve(derivedKey.toString('hex'));
    });
  });

const verifyPassword = async (password, salt, hash) => {
  const check = await hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(check, 'hex'));
};

const normalizeEmail = (email) => String(email || '').trim().toLowerCase();

const pendingRegistrations = new Map();
const pendingEmailVerifications = new Map();
const OTP_TTL_MS = 10 * 60 * 1000;
const generateOtp = () => String(Math.floor(100000 + Math.random() * 900000));
const hashOtp = (code) => crypto.createHash('sha256').update(String(code)).digest('hex');

const getEmailTransporter = () => {
  const { EMAIL_USER, EMAIL_PASS } = process.env;
  if (!EMAIL_USER || !EMAIL_PASS) {
    throw new Error('EMAIL_USER / EMAIL_PASS are not set in .env');
  }
  return nodemailer.createTransport({
    service: 'gmail',
    auth: {
      user: EMAIL_USER,
      pass: EMAIL_PASS,
    },
  });
};

// Schemas & Models
const RegisteredUserSchema = new mongoose.Schema(
  {
    name: { type: String, required: true },
    age: { type: Number, required: true },
    gender: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    passwordHash: { type: String, required: true },
    passwordSalt: { type: String, required: true },
    verified: { type: Boolean, default: false },
    authToken: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now },
  },
  { collection: 'registeredUsers' }
);

const LoggedInUserSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, required: true },
    email: { type: String, required: true },
    name: { type: String, required: true },
    loginAt: { type: Date, default: Date.now },
    userAgent: { type: String },
    ip: { type: String },
  },
  { collection: 'loggedInUsers' }
);

const TodoSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
    title: { type: String, required: true },
    category: { type: String, default: '', index: true },
    description: { type: String, default: '' },
    scope: { type: String, enum: ['daily', 'weekly', 'monthly'], default: 'daily', index: true },
    priority: { type: String, enum: ['low', 'medium', 'high'], default: 'medium', index: true },
    dueDate: { type: Date, default: null, index: true },
    reminderAt: { type: Date, default: null },
    tags: { type: [String], default: [] },
    status: { type: String, enum: ['pending', 'completed'], default: 'pending', index: true },
    completedAt: { type: Date, default: null },
    recurring: {
      enabled: { type: Boolean, default: false },
      frequency: { type: String, enum: ['daily', 'weekly', 'monthly'], default: 'monthly' },
      interval: { type: Number, default: 1 },
    },
    recurrenceParentId: { type: mongoose.Schema.Types.ObjectId, default: null },
  },
  { collection: 'todos', timestamps: true }
);
TodoSchema.index({ userId: 1, status: 1, dueDate: 1 });

const RegisteredUser = mongoose.model('RegisteredUser', RegisteredUserSchema);
const LoggedInUser = mongoose.model('LoggedInUser', LoggedInUserSchema);
const Todo = mongoose.model('Todo', TodoSchema);

const todoRoom = (userId) => `user:${String(userId)}`;
const emitTodosChanged = (userId) => {
  try {
    io.to(todoRoom(userId)).emit('todos:changed', { at: Date.now() });
  } catch {
  }
};

io.on('connection', (socket) => {
  const init = async () => {
    try {
      const authHeader = String(socket.handshake?.auth?.token || '').trim();
      const token = authHeader.toLowerCase().startsWith('bearer ')
        ? authHeader.slice(7).trim()
        : authHeader;

      if (token) {
        let userId = '';
        try {
          const decoded = jwt.verify(token, JWT_SECRET);
          userId = String(decoded?.sub || decoded?.userId || decoded?.id || '').trim();
        } catch {
          userId = '';
        }

        if (mongoose.isValidObjectId(userId)) {
          const u = await RegisteredUser.findById(userId).lean();
          if (u && u.verified === true) {
            const stored = String(u.authToken || '').trim();
            if (stored) {
              if (stored === token) {
                socket.join(todoRoom(u._id));
                return;
              }
            } else {
              try {
                await RegisteredUser.updateOne({ _id: u._id }, { $set: { authToken: token } });
                socket.join(todoRoom(u._id));
                return;
              } catch {
              }
            }
          }
        }
      }

      const userId = String(socket.handshake?.auth?.userId || '').trim();
      if (mongoose.isValidObjectId(userId)) {
        const u = await RegisteredUser.findById(userId).lean();
        if (u && u.verified === true && token) {
          const stored = String(u.authToken || '').trim();
          if (!stored) {
            try {
              await RegisteredUser.updateOne({ _id: u._id }, { $set: { authToken: token } });
              socket.join(todoRoom(u._id));
            } catch {
            }
            return;
          }
          if (stored === token) {
            socket.join(todoRoom(u._id));
          }
        }
      }
    } catch {
    }
  };
  init();
});

// Routes
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, age, gender, email, password } = req.body || {};

    if (!name || !age || !gender || !email || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    const normalizedEmail = normalizeEmail(email);
    const exists = await RegisteredUser.findOne({ email: normalizedEmail }).lean();
    if (exists && exists.verified === true) {
      return res.status(409).json({ error: 'Email is already registered' });
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = await hashPassword(password, salt);

    const otp = generateOtp();
    const otpHash = hashOtp(otp);
    const expiresAt = Date.now() + OTP_TTL_MS;

    pendingRegistrations.set(normalizedEmail, {
      name: String(name).trim(),
      age: Number(age),
      gender: String(gender).trim(),
      email: normalizedEmail,
      passwordHash,
      passwordSalt: salt,
      otpHash,
      expiresAt,
    });

    const transporter = getEmailTransporter();
    const { EMAIL_USER } = process.env;
    await transporter.sendMail({
      from: EMAIL_USER,
      to: normalizedEmail,
      subject: 'Your verification code',
      text: `Your verification code is ${otp}. It expires in 10 minutes.`,
    });

    return res.status(200).json({ message: 'Verification code sent' });
  } catch (err) {
    console.error('Register (send code) error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/register/verify', async (req, res) => {
  try {
    const { email, code } = req.body || {};
    if (!email || !code) {
      return res.status(400).json({ error: 'Email and code are required' });
    }

    const normalizedEmail = normalizeEmail(email);
    const pending = pendingRegistrations.get(normalizedEmail);
    if (!pending) {
      return res.status(400).json({ error: 'Please request a verification code first' });
    }
    if (Date.now() > pending.expiresAt) {
      pendingRegistrations.delete(normalizedEmail);
      return res.status(400).json({ error: 'Verification code expired' });
    }
    if (hashOtp(code) !== pending.otpHash) {
      return res.status(400).json({ error: 'Invalid verification code' });
    }

    const existing = await RegisteredUser.findOne({ email: normalizedEmail });
    if (existing) {
      if (existing.verified === true) {
        pendingRegistrations.delete(normalizedEmail);
        return res.status(409).json({ error: 'Email is already registered' });
      }

      existing.name = pending.name;
      existing.age = pending.age;
      existing.gender = pending.gender;
      existing.passwordHash = pending.passwordHash;
      existing.passwordSalt = pending.passwordSalt;
      existing.verified = true;

      if (!existing.authToken) {
        existing.authToken = jwt.sign({ sub: String(existing._id) }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
      }
      await existing.save();

      pendingRegistrations.delete(normalizedEmail);
      return res.status(200).json({ message: 'Email verified and registered successfully', userId: existing._id });
    }

    const user = await RegisteredUser.create({
      name: pending.name,
      age: pending.age,
      gender: pending.gender,
      email: pending.email,
      passwordHash: pending.passwordHash,
      passwordSalt: pending.passwordSalt,
      verified: true,
    });

    if (!user.authToken) {
      user.authToken = jwt.sign({ sub: String(user._id) }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
      await user.save();
    }

    pendingRegistrations.delete(normalizedEmail);
    return res.status(201).json({ message: 'Email verified and registered successfully', userId: user._id });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ error: 'Email is already registered' });
    }
    console.error('Verify registration error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/verify/send', async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email) {
      return res.status(400).json({ error: 'Email is required' });
    }

    const normalizedEmail = normalizeEmail(email);
    const user = await RegisteredUser.findOne({ email: normalizedEmail }).lean();
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    if (user.verified === true) {
      return res.status(400).json({ error: 'Email is already verified' });
    }

    const otp = generateOtp();
    const otpHash = hashOtp(otp);
    const expiresAt = Date.now() + OTP_TTL_MS;
    pendingEmailVerifications.set(normalizedEmail, { otpHash, expiresAt });

    const transporter = getEmailTransporter();
    const { EMAIL_USER } = process.env;
    await transporter.sendMail({
      from: EMAIL_USER,
      to: normalizedEmail,
      subject: 'Your verification code',
      text: `Your verification code is ${otp}. It expires in 10 minutes.`,
    });

    return res.status(200).json({ message: 'Verification code sent' });
  } catch (err) {
    console.error('Verify send error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/verify/confirm', async (req, res) => {
  try {
    const { email, code } = req.body || {};
    if (!email || !code) {
      return res.status(400).json({ error: 'Email and code are required' });
    }

    const normalizedEmail = normalizeEmail(email);
    const pending = pendingEmailVerifications.get(normalizedEmail);
    if (!pending) {
      return res.status(400).json({ error: 'Please request a verification code first' });
    }
    if (Date.now() > pending.expiresAt) {
      pendingEmailVerifications.delete(normalizedEmail);
      return res.status(400).json({ error: 'Verification code expired' });
    }
    if (hashOtp(code) !== pending.otpHash) {
      return res.status(400).json({ error: 'Invalid verification code' });
    }

    const user = await RegisteredUser.findOne({ email: normalizedEmail });
    if (!user) {
      pendingEmailVerifications.delete(normalizedEmail);
      return res.status(404).json({ error: 'User not found' });
    }

    user.verified = true;
    if (!user.authToken) {
      user.authToken = jwt.sign({ sub: String(user._id) }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
    }
    await user.save();

    pendingEmailVerifications.delete(normalizedEmail);
    return res.status(200).json({ message: 'Email verified successfully' });
  } catch (err) {
    console.error('Verify confirm error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const normalizedEmail = normalizeEmail(email);
    const user = await RegisteredUser.findOne({ email: normalizedEmail });
    if (!user) {
      if (pendingRegistrations.has(normalizedEmail)) {
        return res.status(403).json({ error: 'Your email is not verified' });
      }
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    if (user.verified !== true) {
      return res.status(403).json({ error: 'Your email is not verified' });
    }

    const isValid = await verifyPassword(password, user.passwordSalt, user.passwordHash);
    if (!isValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    await LoggedInUser.create({
      userId: user._id,
      email: user.email,
      name: user.name,
      userAgent: req.get('user-agent') || '',
      ip: req.ip,
    });

    let token = String(user.authToken || '').trim();
    if (!token) {
      token = jwt.sign({ sub: String(user._id) }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
      user.authToken = token;
      await user.save();
    }

    return res.status(200).json({
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        name: user.name,
        age: user.age,
        gender: user.gender,
        email: user.email,
        verified: user.verified === true,
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

const requireVerifiedUser = async (req, res, next) => {
  try {
    const authHeader = String(req.get('authorization') || '').trim();
    const token = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';

    if (token) {
      let userId = '';
      try {
        const decoded = jwt.verify(token, JWT_SECRET);
        userId = String(decoded?.sub || decoded?.userId || decoded?.id || '').trim();
      } catch {
        return res.status(401).json({ error: 'Unauthorized' });
      }

      if (!mongoose.isValidObjectId(userId)) {
        return res.status(401).json({ error: 'Unauthorized' });
      }

      const user = await RegisteredUser.findById(userId).lean();
      if (!user) {
        return res.status(401).json({ error: 'Unauthorized' });
      }
      if (user.verified !== true) {
        return res.status(403).json({ error: 'Your email is not verified' });
      }

      const storedToken = String(user.authToken || '').trim();
      if (storedToken) {
        if (storedToken !== token) {
          return res.status(401).json({ error: 'Unauthorized' });
        }
      } else {
        try {
          await RegisteredUser.updateOne({ _id: user._id }, { $set: { authToken: token } });
        } catch {
        }
      }

      req.user = user;
      return next();
    }

    const userId = String(req.get('x-user-id') || '').trim();
    if (!mongoose.isValidObjectId(userId)) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const user = await RegisteredUser.findById(userId).lean();
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    if (user.verified !== true) {
      return res.status(403).json({ error: 'Your email is not verified' });
    }

    req.user = user;
    return next();
  } catch (err) {
    console.error('Auth middleware error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
};

const escapeRegExp = (value) => String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const startOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
const addDays = (d, days) => new Date(d.getTime() + days * 24 * 60 * 60 * 1000);
const addMonths = (d, months) => {
  const next = new Date(d);
  next.setMonth(next.getMonth() + months);
  return next;
};
const getNextRecurringDueDate = (baseDate, frequency, interval) => {
  const base = baseDate instanceof Date ? baseDate : new Date(baseDate);
  const i = Math.max(1, Number(interval) || 1);
  if (frequency === 'daily') return addDays(base, i);
  if (frequency === 'weekly') return addDays(base, 7 * i);
  return addMonths(base, i);
};
const normalizeTags = (tags) => {
  if (!tags) return [];
  if (Array.isArray(tags)) {
    return tags
      .map((t) => String(t).trim())
      .filter(Boolean)
      .slice(0, 50);
  }
  if (typeof tags === 'string') {
    return tags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 50);
  }
  return [];
};

app.get('/api/users/me', requireVerifiedUser, async (req, res) => {
  try {
    const user = await RegisteredUser.findById(req.user._id).lean();
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    return res.status(200).json({
      user: {
        id: user._id,
        name: user.name,
        age: user.age,
        gender: user.gender,
        email: user.email,
        verified: user.verified === true,
      },
    });
  } catch (err) {
    console.error('Get profile error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/api/users/me', requireVerifiedUser, async (req, res) => {
  try {
    const { name, age, gender } = req.body || {};

    const update = {};
    if (name !== undefined) {
      if (!String(name).trim()) {
        return res.status(400).json({ error: 'Name is required' });
      }
      update.name = String(name).trim();
    }

    if (age !== undefined) {
      const n = Number(age);
      if (!Number.isFinite(n) || n <= 0) {
        return res.status(400).json({ error: 'Please enter a valid age' });
      }
      update.age = n;
    }

    if (gender !== undefined) {
      if (!String(gender).trim()) {
        return res.status(400).json({ error: 'Gender is required' });
      }
      update.gender = String(gender).trim();
    }

    const updated = await RegisteredUser.findByIdAndUpdate(req.user._id, { $set: update }, { new: true }).lean();
    if (!updated) {
      return res.status(404).json({ error: 'User not found' });
    }

    return res.status(200).json({
      user: {
        id: updated._id,
        name: updated.name,
        age: updated.age,
        gender: updated.gender,
        email: updated.email,
        verified: updated.verified === true,
      },
    });
  } catch (err) {
    console.error('Update profile error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/todos', requireVerifiedUser, async (req, res) => {
  try {
    const { status, scope, priority, q, view, recurring, tag, category } = req.query || {};
    const filter = { userId: req.user._id };

    const statusValue = String(status || '').trim().toLowerCase();
    if (statusValue === 'pending' || statusValue === 'completed') {
      filter.status = statusValue;
    }

    const scopeValue = String(scope || '').trim().toLowerCase();
    if (['daily', 'weekly', 'monthly'].includes(scopeValue)) {
      filter.scope = scopeValue;
    }

    const priorityValue = String(priority || '').trim().toLowerCase();
    if (['low', 'medium', 'high'].includes(priorityValue)) {
      filter.priority = priorityValue;
    }

    if (String(recurring || '').trim() === '1' || String(recurring || '').trim().toLowerCase() === 'true') {
      filter['recurring.enabled'] = true;
    }

    if (tag) {
      filter.tags = { $in: [String(tag).trim()] };
    }

    if (category) {
      filter.category = String(category).trim();
    }

    const now = new Date();
    const viewValue = String(view || '').trim().toLowerCase();
    if (viewValue === 'today') {
      const from = startOfDay(now);
      const to = addDays(from, 1);
      filter.dueDate = { $gte: from, $lt: to };
      filter.status = 'pending';
    } else if (viewValue === 'thisweek') {
      const from = startOfDay(now);
      const to = addDays(from, 7);
      filter.dueDate = { $gte: from, $lt: to };
      filter.status = 'pending';
    } else if (viewValue === 'overdue') {
      filter.dueDate = { $lt: now };
      filter.status = 'pending';
    } else if (viewValue === 'upcoming') {
      filter.dueDate = { $gte: now };
      filter.status = 'pending';
    } else if (viewValue === 'completed') {
      filter.status = 'completed';
    }

    if (q) {
      const safe = escapeRegExp(String(q));
      const regex = new RegExp(safe, 'i');
      filter.$or = [{ title: regex }, { description: regex }, { tags: regex }];
    }

    const todos = await Todo.find(filter)
      .sort({ dueDate: 1, createdAt: -1 })
      .lean();

    return res.status(200).json({ todos });
  } catch (err) {
    console.error('List todos error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/todos', requireVerifiedUser, async (req, res) => {
  try {
    const {
      title,
      category,
      description,
      scope,
      priority,
      dueDate,
      reminderAt,
      tags,
      recurring,
    } = req.body || {};

    if (!title || !String(title).trim()) {
      return res.status(400).json({ error: 'Title is required' });
    }

    const scopeValue = ['daily', 'weekly', 'monthly'].includes(String(scope)) ? String(scope) : 'daily';
    const priorityValue = ['low', 'medium', 'high'].includes(String(priority)) ? String(priority) : 'medium';
    const due = dueDate ? new Date(dueDate) : null;
    const reminder = reminderAt ? new Date(reminderAt) : null;
    const tagsNormalized = normalizeTags(tags);
    const categoryValue = category ? String(category).trim() : '';

    const recurringEnabled = Boolean(recurring && recurring.enabled);
    const recurringFrequency = ['daily', 'weekly', 'monthly'].includes(String(recurring?.frequency))
      ? String(recurring.frequency)
      : 'monthly';
    const recurringInterval = Math.max(1, Number(recurring?.interval) || 1);

    const todo = await Todo.create({
      userId: req.user._id,
      title: String(title).trim(),
      category: categoryValue,
      description: description ? String(description) : '',
      scope: scopeValue,
      priority: priorityValue,
      dueDate: due && !Number.isNaN(due.getTime()) ? due : null,
      reminderAt: reminder && !Number.isNaN(reminder.getTime()) ? reminder : null,
      tags: tagsNormalized,
      recurring: {
        enabled: recurringEnabled,
        frequency: recurringFrequency,
        interval: recurringInterval,
      },
    });

    emitTodosChanged(req.user._id);
    return res.status(201).json({ todo });
  } catch (err) {
    console.error('Create todo error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/api/todos/:id', requireVerifiedUser, async (req, res) => {
  try {
    const { id } = req.params || {};
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ error: 'Invalid todo id' });
    }

    const update = {};
    const body = req.body || {};

    if (typeof body.title === 'string') update.title = body.title.trim();
    if (typeof body.category === 'string') update.category = body.category.trim();
    if (typeof body.description === 'string') update.description = body.description;
    if (['daily', 'weekly', 'monthly'].includes(String(body.scope))) update.scope = String(body.scope);
    if (['low', 'medium', 'high'].includes(String(body.priority))) update.priority = String(body.priority);

    if (body.dueDate === null || body.dueDate === '') {
      update.dueDate = null;
    } else if (body.dueDate) {
      const due = new Date(body.dueDate);
      update.dueDate = Number.isNaN(due.getTime()) ? null : due;
    }

    if (body.reminderAt === null || body.reminderAt === '') {
      update.reminderAt = null;
    } else if (body.reminderAt) {
      const reminder = new Date(body.reminderAt);
      update.reminderAt = Number.isNaN(reminder.getTime()) ? null : reminder;
    }

    if (body.tags !== undefined) {
      update.tags = normalizeTags(body.tags);
    }

    if (body.recurring !== undefined) {
      const recurringEnabled = Boolean(body.recurring && body.recurring.enabled);
      const recurringFrequency = ['daily', 'weekly', 'monthly'].includes(String(body.recurring?.frequency))
        ? String(body.recurring.frequency)
        : 'monthly';
      const recurringInterval = Math.max(1, Number(body.recurring?.interval) || 1);
      update.recurring = {
        enabled: recurringEnabled,
        frequency: recurringFrequency,
        interval: recurringInterval,
      };
    }

    const todo = await Todo.findOneAndUpdate(
      { _id: id, userId: req.user._id },
      { $set: update },
      { new: true }
    ).lean();

    if (!todo) {
      return res.status(404).json({ error: 'Todo not found' });
    }

    emitTodosChanged(req.user._id);
    return res.status(200).json({ todo });
  } catch (err) {
    console.error('Update todo error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.delete('/api/todos/:id', requireVerifiedUser, async (req, res) => {
  try {
    const { id } = req.params || {};
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ error: 'Invalid todo id' });
    }

    const deleted = await Todo.findOneAndDelete({ _id: id, userId: req.user._id }).lean();
    if (!deleted) {
      return res.status(404).json({ error: 'Todo not found' });
    }

    emitTodosChanged(req.user._id);
    return res.status(200).json({ message: 'Todo deleted' });
  } catch (err) {
    console.error('Delete todo error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/todos/:id/complete', requireVerifiedUser, async (req, res) => {
  try {
    const { id } = req.params || {};
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ error: 'Invalid todo id' });
    }

    const todo = await Todo.findOne({ _id: id, userId: req.user._id });
    if (!todo) {
      return res.status(404).json({ error: 'Todo not found' });
    }

    if (todo.status === 'completed') {
      return res.status(200).json({ message: 'Todo already completed', todo: todo.toObject() });
    }

    todo.status = 'completed';
    todo.completedAt = new Date();
    await todo.save();

    let regeneratedTodo = null;
    if (todo.recurring && todo.recurring.enabled) {
      const baseDue = todo.dueDate || new Date();
      const nextDue = getNextRecurringDueDate(baseDue, todo.recurring.frequency, todo.recurring.interval);
      regeneratedTodo = await Todo.create({
        userId: todo.userId,
        title: todo.title,
        category: todo.category,
        description: todo.description,
        scope: todo.scope,
        priority: todo.priority,
        dueDate: nextDue,
        reminderAt: todo.reminderAt,
        tags: todo.tags,
        recurring: {
          enabled: true,
          frequency: todo.recurring.frequency,
          interval: todo.recurring.interval,
        },
        recurrenceParentId: todo._id,
      });
    }

    emitTodosChanged(req.user._id);
    return res.status(200).json({
      message: 'Todo completed',
      todo: todo.toObject(),
      regeneratedTodo,
    });
  } catch (err) {
    console.error('Complete todo error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/todos/categories', requireVerifiedUser, async (req, res) => {
  try {
    const categories = await Todo.distinct('category', { userId: req.user._id, category: { $ne: '' } });
    categories.sort((a, b) => String(a).localeCompare(String(b)));
    return res.status(200).json({ categories });
  } catch (err) {
    console.error('Todo categories error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/todos/stats', requireVerifiedUser, async (req, res) => {
  try {
    const userId = req.user._id;
    const now = new Date();

    const todayFrom = startOfDay(now);
    const todayTo = addDays(todayFrom, 1);
    const weekFrom = startOfDay(now);
    const weekTo = addDays(weekFrom, 7);
    const monthFrom = new Date(now.getFullYear(), now.getMonth(), 1);
    const monthTo = new Date(now.getFullYear(), now.getMonth() + 1, 1);

    const buildRange = (from, to) => ({ userId, dueDate: { $gte: from, $lt: to } });

    const statsForRange = async (from, to) => {
      const base = buildRange(from, to);
      const total = await Todo.countDocuments(base);
      const completed = await Todo.countDocuments({ ...base, status: 'completed' });
      const pending = await Todo.countDocuments({ ...base, status: 'pending' });
      const overdue = await Todo.countDocuments({ userId, status: 'pending', dueDate: { $lt: now } });
      return { total, completed, pending, overdue };
    };

    const [today, week, month] = await Promise.all([
      statsForRange(todayFrom, todayTo),
      statsForRange(weekFrom, weekTo),
      statsForRange(monthFrom, monthTo),
    ]);

    return res.status(200).json({ today, week, month });
  } catch (err) {
    console.error('Todo stats error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

const serverPort = Number(PORT) || 5000;
server.listen(serverPort, () => {
  console.log(`Server running on http://localhost:${serverPort}`);
});
