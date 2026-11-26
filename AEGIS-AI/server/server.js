/**
 * AEGIS AI - Node.js Express Server
 * Bridges React Frontend to Python Machine Learning & Cybersecurity Pipelines
 */

const express = require('express');
const cors = require('cors');
const { spawn } = require('child_process');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// Path to Python interpreter and bridge script
const PYTHON_PATH = process.env.PYTHON_PATH || 'python';
const BRIDGE_PATH = path.join(__dirname, 'api_bridge.py');

/**
 * Execute Python bridge script and return parsed JSON
 */
function runPythonBridge(args) {
    return new Promise((resolve, reject) => {
        const process = spawn(PYTHON_PATH, [BRIDGE_PATH, ...args]);
        let stdoutData = '';
        let stderrData = '';

        process.stdout.on('data', (data) => {
            stdoutData += data.toString();
        });

        process.stderr.on('data', (data) => {
            stderrData += data.toString();
        });

        process.on('close', (code) => {
            if (code !== 0) {
                console.error(`Python process error: ${stderrData}`);
                return reject(new Error(stderrData || `Process exited with code ${code}`));
            }
            try {
                const parsed = JSON.parse(stdoutData.trim());
                resolve(parsed);
            } catch (err) {
                reject(new Error(`Failed to parse JSON from Python: ${stdoutData}`));
            }
        });
    });
}

// ----------------------------------------------------
// API Endpoints
// ----------------------------------------------------

// System Status & KPIs
app.get('/api/kpis', async (req, res) => {
    try {
        const data = await runPythonBridge(['kpis']);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Train Machine Learning Classifier
app.post('/api/train', async (req, res) => {
    try {
        const estimators = req.body.estimators || 100;
        const data = await runPythonBridge(['train', '--estimators', estimators.toString()]);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Run Live Detection Scenario
app.post('/api/detect', async (req, res) => {
    try {
        const scenario = req.body.scenario || 'Legitimate Flash Crowd';
        const rows = req.body.rows || 40;
        const data = await runPythonBridge(['detect', '--scenario', scenario, '--rows', rows.toString()]);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Explainable AI (SHAP & Local Attributions)
app.post('/api/explain', async (req, res) => {
    try {
        const scenario = req.body.scenario || 'SYN-Labelled Demonstration Pattern';
        const data = await runPythonBridge(['explain', '--scenario', scenario]);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Audit History Logs
app.get('/api/history', async (req, res) => {
    try {
        const data = await runPythonBridge(['history']);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Available Scenarios
app.get('/api/scenarios', async (req, res) => {
    try {
        const data = await runPythonBridge(['scenarios']);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Start Express Server
app.listen(PORT, () => {
    console.log(`===============================================`);
    console.log(`🛡️  AEGIS AI Node.js Backend Gateway Active`);
    console.log(`📡 Listening on http://localhost:${PORT}`);
    console.log(`===============================================`);
});
