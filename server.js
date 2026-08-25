const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// --- DATABASE CONNECTION ---
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ Connected to MongoDB'))
  .catch(err => console.error('❌ DB Error:', err));

// --- SCHEMAS ---
const UserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  wallet: { type: Number, default: 0 }
});

const ProductSchema = new mongoose.Schema({
  title: { type: String, required: true },
  game: { type: String, required: true },
  price: { type: Number, required: true },
  stock: { type: Number, required: true },
  image: { type: String, default: 'https://via.placeholder.com/200x200?text=Game+Card' },
  delivery_data: { type: String, required: true }
});

const OrderSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  product: { type: mongoose.Schema.Types.ObjectId, ref: 'Product', required: true },
  quantity: { type: Number, required: true },
  total: { type: Number, required: true },
  status: { type: String, default: 'completed' },
  delivered_code: { type: String, required: true },
  date: { type: Date, default: Date.now }
});

const User = mongoose.model('User', UserSchema);
const Product = mongoose.model('Product', ProductSchema);
const Order = mongoose.model('Order', OrderSchema);

// --- USER AUTH ---
app.post('/api/signup', async (req, res) => {
  try {
    const hashed = await bcrypt.hash(req.body.password, 10);
    const user = new User({ email: req.body.email, password: hashed });
    await user.save();
    res.json({ success: true, message: 'User created' });
  } catch (err) {
    res.status(400).json({ error: 'Email already exists' });
  }
});

app.post('/api/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  if (!user) return res.status(400).json({ error: 'User not found' });
  
  const valid = await bcrypt.compare(req.body.password, user.password);
  if (!valid) return res.status(400).json({ error: 'Wrong password' });

  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);
  res.json({ token, user: { email: user.email, wallet: user.wallet, id: user._id } });
});

// --- ADMIN AUTH ---
app.post('/api/admin/login', async (req, res) => {
  const { email, password } = req.body;
  
  if (email === process.env.ADMIN_EMAIL && password === process.env.ADMIN_PASSWORD) {
    const token = jwt.sign({ role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '1d' });
    res.json({ token, message: 'Welcome boss 👑' });
  } else {
    res.status(401).json({ error: 'Wrong credentials' });
  }
});

const adminAuth = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== 'admin') return res.status(403).json({ error: 'Not admin' });
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
};

// --- PUBLIC ROUTES ---
app.get('/api/products', async (req, res) => {
  const products = await Product.find();
  res.json(products);
});

// --- BUY ---
app.post('/api/buy', async (req, res) => {
  const { productId, userId, quantity = 1 } = req.body;
  
  const product = await Product.findById(productId);
  const user = await User.findById(userId);

  if (!product || product.stock < quantity) 
    return res.status(400).json({ error: 'Out of stock' });

  const total = product.price * quantity;
  if (user.wallet < total) 
    return res.status(400).json({ error: 'Insufficient balance' });

  user.wallet -= total;
  product.stock -= quantity;
  await user.save();
  await product.save();

  const order = new Order({
    user: userId,
    product: productId,
    quantity,
    total,
    delivered_code: product.delivery_data
  });
  await order.save();

  res.json({ success: true, code: product.delivery_data, new_balance: user.wallet });
});

// --- ORDER HISTORY ---
app.get('/api/orders/:userId', async (req, res) => {
  try {
    const orders = await Order.find({ user: req.params.userId })
      .populate('product', 'title game image')
      .sort({ date: -1 });
    res.json(orders);
  } catch {
    res.status(500).json({ error: 'Failed to fetch orders' });
  }
});

// --- ADMIN ROUTES ---
app.post('/api/admin/products', adminAuth, async (req, res) => {
  try {
    const product = new Product({
      ...req.body,
      price: Number(req.body.price),
      stock: Number(req.body.stock)
    });
    await product.save();
    res.json({ success: true, product });
  } catch {
    res.status(500).json({ error: 'Failed to add product' });
  }
});

app.get('/api/admin/products', adminAuth, async (req, res) => {
  const products = await Product.find().sort({ createdAt: -1 });
  res.json(products);
});

app.put('/api/admin/products/:id', adminAuth, async (req, res) => {
  try {
    const product = await Product.findByIdAndUpdate(
      req.params.id,
      { $set: { stock: Number(req.body.stock), price: Number(req.body.price), delivery_data: req.body.delivery_data } },
      { new: true }
    );
    res.json({ success: true, product });
  } catch {
    res.status(500).json({ error: 'Update failed' });
  }
});

app.delete('/api/admin/products/:id', adminAuth, async (req, res) => {
  await Product.findByIdAndDelete(req.params.id);
  res.json({ success: true });
});

app.get('/api/admin/orders', adminAuth, async (req, res) => {
  const orders = await Order.find()
    .populate('user', 'email')
    .populate('product', 'title game')
    .sort({ date: -1 })
    .limit(50);
  res.json(orders);
});

// --- DEPOSIT (Paystack) ---
app.post('/api/deposit', async (req, res) => {
  const { userId, amount, email } = req.body;

  try {
    const response = await axios.post(
      'https://api.paystack.co/transaction/initialize',
      {
        email: email,
        amount: amount * 100,
        metadata: { userId: userId }
      },
      {
        headers: {
          Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
          'Content-Type': 'application/json'
        }
      }
    );

    res.json({ 
      authorization_url: response.data.data.authorization_url,
      reference: response.data.data.reference 
    });
  } catch (error) {
    res.status(500).json({ error: 'Deposit initiation failed' });
  }
});

// --- WEBHOOK ---
app.post('/api/webhook/paystack', express.raw({type: 'application/json'}), async (req, res) => {
  const secret = process.env.PAYSTACK_SECRET_KEY;
  const hash = crypto.createHmac('sha512', secret).update(JSON.stringify(req.body)).digest('hex');
  
  if (hash !== req.headers['x-paystack-signature']) {
    return res.status(401).send('Unauthorized');
  }

  const event = req.body;
  
  if (event.event === 'charge.success') {
    const transaction = event.data;
    const userId = transaction.metadata.userId;
    const amount = transaction.amount / 100;

    const user = await User.findById(userId);
    if (user) {
      user.wallet += amount;
      await user.save();
      console.log(`✅ Credited ${amount} to ${user.email}`);
    }
  }

  res.sendStatus(200);
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
