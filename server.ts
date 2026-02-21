import express from 'express';
import { createServer as createViteServer } from 'vite';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';
import { fileURLToPath } from 'url';
import multer from 'multer';
import fs from 'fs';
import Stripe from 'stripe';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const db = new Database('database.db');
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key';

let stripe: Stripe | null = null;
const getStripe = () => {
  if (!stripe && process.env.STRIPE_SECRET_KEY) {
    stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
  }
  return stripe;
};

// Ensure uploads directory exists
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir);
}

// Multer Config
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + '-' + file.originalname);
  }
});
const upload = multer({ storage });

// Initialize Database
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT DEFAULT 'user'
  );

  CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name_ar TEXT,
    name_en TEXT,
    icon TEXT
  );

  CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER,
    name_ar TEXT,
    name_en TEXT,
    description_ar TEXT,
    description_en TEXT,
    price REAL,
    FOREIGN KEY (category_id) REFERENCES categories (id)
  );

  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    service_id INTEGER,
    quantity INTEGER DEFAULT 1,
    notes TEXT,
    file_path TEXT,
    status TEXT DEFAULT 'pending',
    payment_status TEXT DEFAULT 'unpaid',
    payment_intent_id TEXT,
    payment_method TEXT,
    receipt_path TEXT,
    delivery_date TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id),
    FOREIGN KEY (service_id) REFERENCES services (id)
  );
`);

// Migration: Add columns if they don't exist (for existing databases)
try { db.exec("ALTER TABLE orders ADD COLUMN quantity INTEGER DEFAULT 1"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN notes TEXT"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN file_path TEXT"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN payment_status TEXT DEFAULT 'unpaid'"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN payment_intent_id TEXT"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN payment_method TEXT"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN receipt_path TEXT"); } catch(e) {}
try { db.exec("ALTER TABLE orders ADD COLUMN delivery_date TEXT"); } catch(e) {}

// Seed initial data if empty
const userCount = db.prepare('SELECT count(*) as count FROM users').get() as { count: number };
if (userCount.count === 0) {
  const adminPassword = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?)').run('admin', adminPassword, 'admin');
  
  const cat1 = db.prepare('INSERT INTO categories (name_ar, name_en, icon) VALUES (?, ?, ?)').run('الترجمة المعتمدة', 'Certified Translation', 'Languages').lastInsertRowid;
  const cat2 = db.prepare('INSERT INTO categories (name_ar, name_en, icon) VALUES (?, ?, ?)').run('الدعاية والتصميم', 'Marketing & Design', 'Palette').lastInsertRowid;

  db.prepare('INSERT INTO services (category_id, name_ar, name_en, description_ar, description_en, price) VALUES (?, ?, ?, ?, ?, ?)').run(
    cat1, 'ترجمة هوية / إقامة', 'ID / Residency Translation', 'ترجمة رسمية معتمدة لكافة الجهات', 'Official certified translation for all authorities', 150
  );
  db.prepare('INSERT INTO services (category_id, name_ar, name_en, description_ar, description_en, price) VALUES (?, ?, ?, ?, ?, ?)').run(
    cat2, 'برمجة متجر إلكتروني', 'E-commerce Development', 'تصميم متجاوب مع بوابات دفع', 'Responsive design with payment gateways', 2500
  );
}

async function startServer() {
  const app = express();
  app.use(express.json());
  app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

  // Auth Middleware
  const authenticate = (req: any, res: any, next: any) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    try {
      req.user = jwt.verify(token, JWT_SECRET);
      next();
    } catch (e) {
      res.status(401).json({ error: 'Invalid token' });
    }
  };

  const isAdmin = (req: any, res: any, next: any) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    next();
  };

  // API Routes
  app.post('/api/auth/register', (req, res) => {
    const { username, password } = req.body;
    try {
      const hashedPassword = bcrypt.hashSync(password, 10);
      const result = db.prepare('INSERT INTO users (username, password) VALUES (?, ?)').run(username, hashedPassword);
      const token = jwt.sign({ id: result.lastInsertRowid, username, role: 'user' }, JWT_SECRET);
      res.json({ token, user: { id: result.lastInsertRowid, username, role: 'user' } });
    } catch (e) {
      res.status(400).json({ error: 'Username already exists' });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username) as any;
    if (user && bcrypt.compareSync(password, user.password)) {
      const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET);
      res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
    } else {
      res.status(401).json({ error: 'Invalid credentials' });
    }
  });

  app.get('/api/categories', (req, res) => {
    const categories = db.prepare('SELECT * FROM categories').all();
    res.json(categories);
  });

  app.post('/api/categories', authenticate, isAdmin, (req, res) => {
    const { name_ar, name_en, icon } = req.body;
    const result = db.prepare('INSERT INTO categories (name_ar, name_en, icon) VALUES (?, ?, ?)').run(name_ar, name_en, icon || 'Languages');
    res.json({ id: result.lastInsertRowid });
  });

  app.delete('/api/categories/:id', authenticate, isAdmin, (req, res) => {
    // Check if category has services
    const services = db.prepare('SELECT count(*) as count FROM services WHERE category_id = ?').get(req.params.id) as { count: number };
    if (services.count > 0) {
      return res.status(400).json({ error: 'Cannot delete category with active services' });
    }
    db.prepare('DELETE FROM categories WHERE id = ?').run(req.params.id);
    res.json({ success: true });
  });

  app.get('/api/services', (req, res) => {
    const services = db.prepare('SELECT * FROM services').all();
    res.json(services);
  });

  app.post('/api/services', authenticate, isAdmin, (req, res) => {
    const { category_id, name_ar, name_en, description_ar, description_en, price } = req.body;
    const result = db.prepare('INSERT INTO services (category_id, name_ar, name_en, description_ar, description_en, price) VALUES (?, ?, ?, ?, ?, ?)').run(category_id, name_ar, name_en, description_ar, description_en, price);
    res.json({ id: result.lastInsertRowid });
  });

  app.put('/api/services/:id', authenticate, isAdmin, (req, res) => {
    const { category_id, name_ar, name_en, description_ar, description_en, price } = req.body;
    db.prepare('UPDATE services SET category_id = ?, name_ar = ?, name_en = ?, description_ar = ?, description_en = ?, price = ? WHERE id = ?').run(category_id, name_ar, name_en, description_ar, description_en, price, req.params.id);
    res.json({ success: true });
  });

  app.delete('/api/services/:id', authenticate, isAdmin, (req, res) => {
    db.prepare('DELETE FROM services WHERE id = ?').run(req.params.id);
    res.json({ success: true });
  });

  app.get('/api/orders', authenticate, (req: any, res) => {
    let orders;
    if (req.user.role === 'admin') {
      orders = db.prepare(`
        SELECT orders.*, services.name_ar as service_name_ar, services.name_en as service_name_en, services.price, users.username 
        FROM orders 
        JOIN services ON orders.service_id = services.id 
        JOIN users ON orders.user_id = users.id
      `).all();
    } else {
      orders = db.prepare(`
        SELECT orders.*, services.name_ar as service_name_ar, services.name_en as service_name_en, services.price 
        FROM orders 
        JOIN services ON orders.service_id = services.id 
        WHERE user_id = ?
      `).all(req.user.id);
    }
    res.json(orders);
  });

  app.post('/api/orders', authenticate, upload.fields([{ name: 'file', maxCount: 1 }, { name: 'receipt', maxCount: 1 }]), (req: any, res) => {
    const { service_id, quantity, notes, payment_method } = req.body;
    const files = req.files as { [fieldname: string]: Express.Multer.File[] };
    
    const file_path = files['file'] ? `/uploads/${files['file'][0].filename}` : null;
    const receipt_path = files['receipt'] ? `/uploads/${files['receipt'][0].filename}` : null;
    
    // Get service price
    const service = db.prepare('SELECT price FROM services WHERE id = ?').get(service_id) as any;
    if (!service) return res.status(404).json({ error: 'Service not found' });
    
    const result = db.prepare('INSERT INTO orders (user_id, service_id, quantity, notes, file_path, payment_method, receipt_path) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      req.user.id, 
      service_id, 
      quantity || 1, 
      notes || '', 
      file_path,
      payment_method || 'cod',
      receipt_path
    );
    res.json({ id: result.lastInsertRowid });
  });

  app.post('/api/create-payment-intent', authenticate, async (req: any, res) => {
    const { order_id } = req.body;
    const order = db.prepare(`
      SELECT orders.*, services.price 
      FROM orders 
      JOIN services ON orders.service_id = services.id 
      WHERE orders.id = ? AND orders.user_id = ?
    `).get(order_id, req.user.id) as any;

    if (!order) return res.status(404).json({ error: 'Order not found' });

    const stripeClient = getStripe();
    if (!stripeClient) {
      // If Stripe is not configured, we simulate success for demo purposes
      // But in a real app, we'd return an error
      return res.status(503).json({ error: 'Payment gateway not configured' });
    }

    try {
      const amount = Math.round(order.price * order.quantity * 100); // in cents
      const paymentIntent = await stripeClient.paymentIntents.create({
        amount,
        currency: 'sar',
        metadata: { order_id: order.id.toString() },
      });

      db.prepare('UPDATE orders SET payment_intent_id = ? WHERE id = ?').run(paymentIntent.id, order.id);
      res.json({ clientSecret: paymentIntent.client_secret });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.post('/api/confirm-payment', authenticate, async (req: any, res) => {
    const { payment_intent_id } = req.body;
    const stripeClient = getStripe();
    
    if (!stripeClient) {
      // Simulation for demo
      db.prepare("UPDATE orders SET payment_status = 'paid' WHERE payment_intent_id = ?").run(payment_intent_id);
      return res.json({ success: true });
    }

    try {
      const intent = await stripeClient.paymentIntents.retrieve(payment_intent_id);
      if (intent.status === 'succeeded') {
        db.prepare("UPDATE orders SET payment_status = 'paid' WHERE payment_intent_id = ?").run(payment_intent_id);
        res.json({ success: true });
      } else {
        res.status(400).json({ error: 'Payment not successful' });
      }
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.patch('/api/orders/:id/payment', authenticate, upload.single('receipt'), (req: any, res) => {
    const { payment_method } = req.body;
    const receipt_path = req.file ? `/uploads/${req.file.filename}` : null;
    
    const order = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id) as any;
    if (!order) return res.status(404).json({ error: 'Order not found' });

    if (receipt_path) {
      db.prepare('UPDATE orders SET payment_method = ?, receipt_path = ? WHERE id = ?').run(payment_method, receipt_path, req.params.id);
    } else {
      db.prepare('UPDATE orders SET payment_method = ? WHERE id = ?').run(payment_method, req.params.id);
    }
    
    res.json({ success: true });
  });

  app.delete('/api/orders/:id', authenticate, (req: any, res) => {
    const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id) as any;
    if (!order) return res.status(404).json({ error: 'Order not found' });
    
    // User can only delete their own pending orders
    if (req.user.role !== 'admin') {
      if (order.user_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
      if (order.status !== 'pending') return res.status(400).json({ error: 'Cannot delete approved order' });
    }
    
    db.prepare('DELETE FROM orders WHERE id = ?').run(req.params.id);
    res.json({ success: true });
  });

  app.patch('/api/orders/:id/status', authenticate, isAdmin, (req, res) => {
    const { status } = req.body;
    db.prepare('UPDATE orders SET status = ? WHERE id = ?').run(status, req.params.id);
    res.json({ success: true });
  });

  app.patch('/api/orders/:id/delivery', authenticate, isAdmin, (req, res) => {
    const { delivery_date } = req.body;
    db.prepare('UPDATE orders SET delivery_date = ? WHERE id = ?').run(delivery_date, req.params.id);
    res.json({ success: true });
  });

  // Vite middleware
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (req, res) => {
      res.sendFile(path.join(__dirname, 'dist', 'index.html'));
    });
  }

  app.listen(3000, '0.0.0.0', () => {
    console.log('Server running on http://localhost:3000');
  });
}

startServer();
