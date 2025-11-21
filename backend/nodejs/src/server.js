const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const Bull = require('bull');
const Redis = require('redis');
const axios = require('axios');
const winston = require('winston');
const cron = require('node-cron');

require('dotenv').config();

// Configure logging
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'logs/error.log', level: 'error' }),
    new winston.transports.File({ filename: 'logs/combined.log' }),
    new winston.transports.Console({
      format: winston.format.simple()
    })
  ]
});

// Initialize Express app
const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

// Configuration
const PORT = process.env.NODE_PORT || 3000;
const PYTHON_API_URL = process.env.PYTHON_API_URL || 'http://localhost:8000';
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';
const REDIS_URL = process.env.REDIS_URL || 'redis://localhost:6379';

// Redis connection for Bull queues
const redisConfig = {
  host: process.env.REDIS_HOST || 'localhost',
  port: process.env.REDIS_PORT || 6379,
  maxRetriesPerRequest: 3
};

// Initialize queues
const scanQueue = new Bull('scan processing', { redis: redisConfig });
const alertQueue = new Bull('alert processing', { redis: redisConfig });

// Middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"],
    },
  },
}));

app.use(cors());
app.use(morgan('combined', { stream: { write: message => logger.info(message.trim()) } }));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP, please try again later.'
});
app.use('/api/', limiter);

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// WebSocket connection handling
io.on('connection', (socket) => {
  logger.info(`Client connected: ${socket.id}`);

  socket.on('join-scan-room', (scanId) => {
    socket.join(`scan-${scanId}`);
    logger.info(`Client ${socket.id} joined scan room: ${scanId}`);
  });

  socket.on('disconnect', () => {
    logger.info(`Client disconnected: ${socket.id}`);
  });
});

// Broadcast scan updates via WebSocket
const broadcastScanUpdate = (scanId, update) => {
  io.to(`scan-${scanId}`).emit('scan-update', {
    scanId,
    update,
    timestamp: new Date().toISOString()
  });
};

// Routes

// Health check
app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    service: 'SecureIntel Hub Node.js Backend',
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// Authentication routes
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Simple authentication (enhance for production)
    if (username === 'admin' && password === 'admin') {
      const token = jwt.sign(
        { username, role: 'admin' },
        JWT_SECRET,
        { expiresIn: '24h' }
      );

      res.json({
        token,
        user: { username, role: 'admin' },
        expiresIn: '24h'
      });
    } else {
      res.status(401).json({ error: 'Invalid credentials' });
    }
  } catch (error) {
    logger.error('Login error:', error);
    res.status(500).json({ error: 'Authentication failed' });
  }
});

// Scan orchestration routes
app.post('/api/scans', authenticateToken, async (req, res) => {
  try {
    const { targets, scanTypes, priority } = req.body;

    // Validate input
    if (!targets || !Array.isArray(targets) || targets.length === 0) {
      return res.status(400).json({ error: 'Valid targets array required' });
    }

    // Forward to Python backend
    const response = await axios.post(`${PYTHON_API_URL}/api/v1/scans`, {
      targets,
      scan_types: scanTypes || ['nmap', 'nuclei'],
      priority: priority || 'medium'
    }, {
      headers: {
        'Authorization': req.headers.authorization,
        'Content-Type': 'application/json'
      }
    });

    const scanId = response.data.scan_id;

    // Add to processing queue
    await scanQueue.add('process-scan', {
      scanId,
      targets,
      scanTypes,
      priority,
      requestedBy: req.user.username
    }, {
      attempts: 3,
      backoff: {
        type: 'exponential',
        delay: 2000
      }
    });

    // Broadcast scan initiation
    broadcastScanUpdate(scanId, {
      status: 'initiated',
      targets,
      scanTypes
    });

    res.json({
      scanId,
      status: 'initiated',
      message: 'Scan request queued for processing'
    });

  } catch (error) {
    logger.error('Scan initiation error:', error.message);
    res.status(500).json({ 
      error: 'Failed to initiate scan',
      details: error.response?.data || error.message
    });
  }
});

app.get('/api/scans/:scanId', authenticateToken, async (req, res) => {
  try {
    const { scanId } = req.params;

    const response = await axios.get(`${PYTHON_API_URL}/api/v1/scans/${scanId}`, {
      headers: {
        'Authorization': req.headers.authorization
      }
    });

    res.json(response.data);

  } catch (error) {
    logger.error('Get scan error:', error.message);
    if (error.response?.status === 404) {
      res.status(404).json({ error: 'Scan not found' });
    } else {
      res.status(500).json({ error: 'Failed to retrieve scan results' });
    }
  }
});

app.get('/api/scans', authenticateToken, async (req, res) => {
  try {
    const { status, limit = 50, offset = 0 } = req.query;

    const response = await axios.get(`${PYTHON_API_URL}/api/v1/scans`, {
      params: { status, limit, offset },
      headers: {
        'Authorization': req.headers.authorization
      }
    });

    res.json(response.data);

  } catch (error) {
    logger.error('List scans error:', error.message);
    res.status(500).json({ error: 'Failed to list scans' });
  }
});

// Intelligent query routes
app.post('/api/query', authenticateToken, async (req, res) => {
  try {
    const { query, context, filters } = req.body;

    if (!query) {
      return res.status(400).json({ error: 'Query text required' });
    }

    const response = await axios.post(`${PYTHON_API_URL}/api/v1/query`, {
      query,
      context,
      filters
    }, {
      headers: {
        'Authorization': req.headers.authorization,
        'Content-Type': 'application/json'
      }
    });

    res.json(response.data);

  } catch (error) {
    logger.error('Query processing error:', error.message);
    res.status(500).json({ 
      error: 'Query processing failed',
      details: error.response?.data || error.message
    });
  }
});

// Dashboard and analytics routes
app.get('/api/dashboard/stats', authenticateToken, async (req, res) => {
  try {
    const response = await axios.get(`${PYTHON_API_URL}/api/v1/dashboard/stats`, {
      headers: {
        'Authorization': req.headers.authorization
      }
    });

    // Add Node.js specific stats
    const nodeStats = {
      queue_stats: {
        scan_queue: await scanQueue.getJobCounts(),
        alert_queue: await alertQueue.getJobCounts()
      },
      system_stats: {
        uptime: process.uptime(),
        memory_usage: process.memoryUsage(),
        node_version: process.version
      }
    };

    res.json({
      ...response.data,
      node_stats: nodeStats
    });

  } catch (error) {
    logger.error('Dashboard stats error:', error.message);
    res.status(500).json({ error: 'Failed to get dashboard statistics' });
  }
});

// Report generation routes
app.post('/api/reports/generate', authenticateToken, async (req, res) => {
  try {
    const { scanIds, reportType = 'comprehensive', format = 'pdf' } = req.body;

    if (!scanIds || !Array.isArray(scanIds)) {
      return res.status(400).json({ error: 'Valid scan IDs array required' });
    }

    const response = await axios.post(`${PYTHON_API_URL}/api/v1/reports/generate`, {
      scan_ids: scanIds,
      report_type: reportType,
      format
    }, {
      headers: {
        'Authorization': req.headers.authorization,
        'Content-Type': 'application/json'
      }
    });

    res.json(response.data);

  } catch (error) {
    logger.error('Report generation error:', error.message);
    res.status(500).json({ 
      error: 'Report generation failed',
      details: error.response?.data || error.message
    });
  }
});

// Attack path analysis routes
app.get('/api/attack-paths/:assetId', authenticateToken, async (req, res) => {
  try {
    const { assetId } = req.params;
    const { maxHops = 10 } = req.query;

    const response = await axios.get(`${PYTHON_API_URL}/api/v1/attack-paths/${assetId}`, {
      params: { max_hops: maxHops },
      headers: {
        'Authorization': req.headers.authorization
      }
    });

    res.json(response.data);

  } catch (error) {
    logger.error('Attack path analysis error:', error.message);
    res.status(500).json({ error: 'Attack path analysis failed' });
  }
});

// Queue processing
scanQueue.process('process-scan', async (job) => {
  const { scanId, targets, scanTypes, priority } = job.data;

  try {
    logger.info(`Processing scan ${scanId} for targets: ${targets.join(', ')}`);

    // Update progress
    job.progress(10);
    broadcastScanUpdate(scanId, { status: 'processing', progress: 10 });

    // Monitor scan progress by polling Python backend
    let completed = false;
    let attempts = 0;
    const maxAttempts = 60; // 5 minutes with 5-second intervals

    while (!completed && attempts < maxAttempts) {
      await new Promise(resolve => setTimeout(resolve, 5000)); // Wait 5 seconds

      try {
        const response = await axios.get(`${PYTHON_API_URL}/api/v1/scans/${scanId}`, {
          headers: {
            'Authorization': `Bearer ${JWT_SECRET}` // Use service token
          }
        });

        const status = response.data.status;
        const progress = Math.min(20 + (attempts * 2), 90);

        job.progress(progress);
        broadcastScanUpdate(scanId, { 
          status, 
          progress,
          vulnerabilities_found: response.data.vulnerabilities?.length || 0
        });

        if (status === 'completed' || status === 'failed') {
          completed = true;
          job.progress(100);
          
          // Trigger alert processing if vulnerabilities found
          if (status === 'completed' && response.data.vulnerabilities?.length > 0) {
            await alertQueue.add('process-alerts', {
              scanId,
              vulnerabilities: response.data.vulnerabilities
            });
          }
        }

      } catch (pollError) {
        logger.warn(`Failed to poll scan status: ${pollError.message}`);
      }

      attempts++;
    }

    if (!completed) {
      throw new Error('Scan monitoring timeout');
    }

    logger.info(`Scan ${scanId} processing completed`);
    return { scanId, status: 'completed' };

  } catch (error) {
    logger.error(`Scan processing failed for ${scanId}:`, error.message);
    broadcastScanUpdate(scanId, { status: 'failed', error: error.message });
    throw error;
  }
});

// Alert processing
alertQueue.process('process-alerts', async (job) => {
  const { scanId, vulnerabilities } = job.data;

  try {
    // Process high and critical severity alerts
    const criticalVulns = vulnerabilities.filter(v => 
      ['critical', 'high'].includes(v.severity?.toLowerCase())
    );

    if (criticalVulns.length > 0) {
      // Broadcast critical alerts
      io.emit('critical-alert', {
        scanId,
        alertType: 'critical_vulnerabilities',
        count: criticalVulns.length,
        vulnerabilities: criticalVulns.slice(0, 5), // Top 5
        timestamp: new Date().toISOString()
      });

      logger.warn(`Critical alert: ${criticalVulns.length} high/critical vulnerabilities found in scan ${scanId}`);
    }

    return { processed: vulnerabilities.length, critical: criticalVulns.length };

  } catch (error) {
    logger.error(`Alert processing failed for ${scanId}:`, error.message);
    throw error;
  }
});

// Scheduled tasks
cron.schedule('0 2 * * *', async () => {
  // Daily cleanup task
  logger.info('Running daily cleanup task');
  
  try {
    // Clean old completed jobs
    await scanQueue.clean(24 * 60 * 60 * 1000, 'completed'); // 24 hours
    await alertQueue.clean(24 * 60 * 60 * 1000, 'completed');
    
    logger.info('Daily cleanup completed');
  } catch (error) {
    logger.error('Daily cleanup failed:', error.message);
  }
});

// Error handling middleware
app.use((error, req, res, next) => {
  logger.error('Unhandled error:', error);
  res.status(500).json({
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? error.message : 'Something went wrong'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

// Graceful shutdown
process.on('SIGTERM', async () => {
  logger.info('SIGTERM received, shutting down gracefully');
  
  server.close(() => {
    logger.info('HTTP server closed');
  });
  
  await scanQueue.close();
  await alertQueue.close();
  
  process.exit(0);
});

// Start server
server.listen(PORT, () => {
  logger.info(`SecureIntel Hub Node.js Backend running on port ${PORT}`);
  logger.info(`Environment: ${process.env.NODE_ENV || 'development'}`);
  logger.info(`Python API URL: ${PYTHON_API_URL}`);
});

module.exports = { app, server, io };

