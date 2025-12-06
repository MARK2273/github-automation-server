// Load environment variables from .env file
require('dotenv').config();
const express = require('express');
const axios = require('axios');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// --- CONFIGURATION ---
const GITHUB_TOKEN = process.env.GITHUB_TOKEN;
const BASE_BRANCH = process.env.BASE_BRANCH || 'pre-development';
const WHITELISTED_BRANCHES = process.env.WHITELISTED_BRANCHES.split(',').map(b => b.trim());
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

// Middleware to parse incoming JSON payloads from GitHub
app.use(express.json());

// --- GitHub API Setup ---
const githubApi = axios.create({
    baseURL: 'https://api.github.com',
    headers: {
        Authorization: `token ${GITHUB_TOKEN}`,
        Accept: 'application/vnd.github.v3+json',
        'User-Agent': 'Node.js Automated PR Server',
    },
});

/**
 * 1. Security Check: Verifies the GitHub webhook signature
 */
function verifySignature(req, res, next) {
    if (!WEBHOOK_SECRET) {
        console.warn('WEBHOOK_SECRET is not set. Skipping signature verification.');
        return next();
    }

    const signature = req.headers['x-hub-signature-256'];
    const payload = JSON.stringify(req.body);
    const hmac = crypto.createHmac('sha256', WEBHOOK_SECRET);
    const digest = 'sha256=' + hmac.update(payload).digest('hex');

    if (signature && signature === digest) {
        return next();
    } else {
        console.error('Webhook signature verification failed.');
        return res.status(401).send('Invalid signature.');
    }
}

/**
 * 2. Logic Check: Verifies if the pushed branch is whitelisted
 */
function isBranchWhitelisted(branchName) {
    // Regex logic similar to n8n's IF node with 'Regex' operation
    const regex = new RegExp(`^(${WHITELISTED_BRANCHES.join('|')})$`);
    return regex.test(branchName);
}

/**
 * 3. Core Workflow: Create and Merge PR
 */
async function createAndMergePR(payload) {
    const fullRef = payload.ref;
    const headBranch = fullRef.split('/').pop();
    const repoOwner = payload.repository.owner.login;
    const repoName = payload.repository.name;

    if (!isBranchWhitelisted(headBranch)) {
        console.log(`Branch '${headBranch}' not whitelisted. Skipping PR creation.`);
        return;
    }

    const prTitle = `Auto PR: Merge ${headBranch} into ${BASE_BRANCH}`;
    const prEndpoint = `/repos/${repoOwner}/${repoName}/pulls`;

    try {
        // --- Create PR ---
        console.log(`1. Creating PR for ${headBranch} -> ${BASE_BRANCH}...`);
        const createPrResponse = await githubApi.post(prEndpoint, {
            title: prTitle,
            head: headBranch,
            base: BASE_BRANCH,
        });

        const prNumber = createPrResponse.data.number;
        const mergeEndpoint = `/repos/${repoOwner}/${repoName}/pulls/${prNumber}/merge`;
        console.log(`PR #${prNumber} created successfully.`);

        // --- Wait for mergeability (Optional but recommended) ---
        // In a real-world scenario, you might add a delay or loop to check mergeability status.
        // For simplicity, we'll try to merge immediately, which may fail on conflict (409).
        await new Promise(resolve => setTimeout(resolve, 5000)); // Wait 5 seconds

        // --- Merge PR ---
        console.log(`2. Attempting to merge PR #${prNumber}...`);
        const mergePrResponse = await githubApi.put(mergeEndpoint);

        if (mergePrResponse.data.merged) {
            console.log(`PR #${prNumber} successfully merged.`);
        } else {
            // GitHub API typically returns 200 even if merge fails (e.g., on conflict), but sets merged: false
            throw new Error("Merge attempted but PR was not marked as merged. Likely a conflict.");
        }

    } catch (error) {
        // --- Error Handling (Like the n8n Catch Block) ---
        if (error.response && error.response.status === 409) {
            console.error(`Merge conflict for ${headBranch}. PR left open for manual review.`);
        } else if (error.response) {
            console.error(`GitHub API Error (${error.response.status}):`, error.response.data);
        } else {
            console.error('An unexpected error occurred:', error.message);
        }
    }
}

// --- Webhook Endpoint ---
// --- Webhook Endpoint ---
app.post('/github-webhook', verifySignature, (req, res) => {
    const event = req.headers['x-github-event'];

    // --- START CRITICAL FIX HERE ---
    let payload;

    // Check if GitHub sent the data as form-urlencoded (common setup)
    if (req.headers['content-type'] === 'application/x-www-form-urlencoded' && req.body && req.body.payload) {
        try {
            // The JSON payload is inside the 'payload' key, and it must be parsed manually
            payload = JSON.parse(req.body.payload);
        } catch (e) {
            console.error('Error parsing JSON from form-urlencoded payload:', e);
            return res.status(400).send('Invalid payload format.');
        }
    } else {
        // Assume standard JSON body, or use the body Express parsed
        payload = req.body;
    }
    // --- END CRITICAL FIX HERE ---

    if (event === 'push') {
        // Pass the manually parsed payload to the core function
        createAndMergePR(payload);
    } else {
        console.log(`Received event: ${event}. Ignoring.`);
    }

    // Respond quickly to GitHub
    res.status(200).send('Webhook received and processing started.');
});

// --- Start Server ---
app.listen(PORT, () => {
    console.log(`Server listening on port ${PORT}`);
    console.log(`Webhook URL is https://YourServerURL/github-webhook`);
    console.log(`Whitelisted branches (Regex): ${WHITELISTED_BRANCHES.join('|')}`);
});

module.exports = app;