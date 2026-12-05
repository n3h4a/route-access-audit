const router = express.Router();
router.get('/orders/:orderId', requireAuth, (req, res) => { res.json({}); });
router.post('/orders', (req, res) => { const x = req.body; res.json(x); });
app.use('/api', router);
axios.get('/not/a/route');
