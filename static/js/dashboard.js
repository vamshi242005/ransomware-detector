// Global variables
let velocityChart = null;
const chartDataPoints = 30;
let lastSeenAlertTimestamp = null;
let activeDetectorState = false;
let alertsCount = 0;

// Initialize Dashboard
document.addEventListener("DOMContentLoaded", () => {
    initChart();
    setupSliders();
    setupEventListeners();
    
    // Initial fetch
    fetchStatus();
    
    // Poll status every 1.5 seconds
    setInterval(fetchStatus, 1500);
});

// Chart.js Setup
function initChart() {
    const ctx = document.getElementById('velocity-chart').getContext('2d');
    
    // Create zero-filled initial data
    const labels = Array(chartDataPoints).fill('');
    const data = Array(chartDataPoints).fill(0);
    
    velocityChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Event Rate (writes / sec)',
                data: data,
                borderColor: '#ef4444',
                backgroundColor: 'rgba(239, 68, 68, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                pointRadius: 0,
                fill: true
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: { display: false },
                y: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8', font: { family: 'Space Grotesk' } },
                    suggestedMax: 10,
                    beginAtZero: true
                }
            }
        }
    });
}

// Update Chart Data
function updateChart(newValue) {
    if (!velocityChart) return;
    
    const dataset = velocityChart.data.datasets[0].data;
    dataset.push(newValue);
    if (dataset.length > chartDataPoints) {
        dataset.shift();
    }
    velocityChart.update('none'); // Update without animation for performance
}

// Config Sliders Sync
function setupSliders() {
    const sliders = [
        { id: 'threshold', labelId: 'threshold-val', suffix: '' },
        { id: 'window', labelId: 'window-val', suffix: 's' },
        { id: 'entropy_threshold', labelId: 'entropy-val', suffix: '' }
    ];
    
    sliders.forEach(slider => {
        const input = document.getElementById(slider.id);
        const label = document.getElementById(slider.labelId);
        if (input && label) {
            input.addEventListener('input', (e) => {
                label.textContent = e.target.value + slider.suffix;
            });
        }
    });
}

// Setup Interactive Controls
function setupEventListeners() {
    // Detector toggle button
    const toggleBtn = document.getElementById('toggle-detector-btn');
    toggleBtn.addEventListener('click', toggleDetector);
    
    // Config form submission
    const configForm = document.getElementById('config-form');
    configForm.addEventListener('submit', saveConfig);
    
    // Simulator buttons
    setupSimButton('sim-populate-btn', 'populate');
    setupSimButton('sim-rename-btn', 'attack_rename');
    setupSimButton('sim-encrypt-btn', 'attack_encrypt');
    setupSimButton('sim-note-btn', 'attack_note');
    setupSimButton('sim-all-btn', 'attack_all');
    setupSimButton('sim-clean-btn', 'clean');
    
    // Alert modal close button
    const closeModalBtn = document.getElementById('close-modal-btn');
    closeModalBtn.addEventListener('click', () => {
        document.getElementById('alert-modal').classList.add('hidden');
    });
}

// Helper to bind API calls to Simulator Buttons
function setupSimButton(btnId, mode) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    
    btn.addEventListener('click', () => {
        // Disable button briefly
        btn.disabled = true;
        const origContent = btn.innerHTML;
        btn.innerHTML = `<i class="fa-solid fa-spinner animate-spin"></i> Triggering...`;
        
        fetch('/api/simulator', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode: mode })
        })
        .then(res => res.json())
        .then(data => {
            setTimeout(() => {
                btn.disabled = false;
                btn.innerHTML = origContent;
            }, 1000);
        })
        .catch(err => {
            console.error(err);
            btn.disabled = false;
            btn.innerHTML = origContent;
        });
    });
}

// Toggle Detector State
function toggleDetector() {
    const action = activeDetectorState ? "stop" : "start";
    fetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: action })
    })
    .then(res => res.json())
    .then(data => {
        fetchStatus();
    })
    .catch(err => console.error("Error toggling detector:", err));
}

// Save Configuration
function saveConfig(e) {
    e.preventDefault();
    const configData = {
        threshold: parseInt(document.getElementById('threshold').value),
        window: parseInt(document.getElementById('window').value),
        entropy_threshold: parseFloat(document.getElementById('entropy_threshold').value),
        response_action: document.getElementById('response_action').value,
        enable_notifications: document.getElementById('enable_notifications').checked
    };
    
    fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(configData)
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            showTemporaryButtonStatus('Apply & Save Config', 'success');
        } else {
            alert("Failed to save config: " + data.error);
        }
    })
    .catch(err => console.error("Error saving config:", err));
}

function showTemporaryButtonStatus(text, status) {
    const btn = document.querySelector('#config-form button[type="submit"]');
    const origContent = btn.innerHTML;
    if (status === 'success') {
        btn.innerHTML = `<i class="fa-solid fa-circle-check text-success"></i> Saved successfully!`;
        btn.classList.add('btn-success');
    }
    setTimeout(() => {
        btn.innerHTML = origContent;
        btn.classList.remove('btn-success');
    }, 2000);
}

// Fetch Agent Status and updates UI elements
function fetchStatus() {
    fetch('/api/status')
        .then(res => res.json())
        .then(data => {
            // Update Active Status Indicators
            activeDetectorState = data.is_running;
            updateStatusUI(data.is_running);
            
            // Populate config controls (on first load only, or if inputs aren't focused)
            populateConfigUI(data.config);
            
            // Update Metrics Cards
            document.getElementById('metric-rate').textContent = data.event_rate;
            document.getElementById('metric-files').textContent = data.honeypot_files_count;
            document.getElementById('metric-alerts').textContent = data.alerts.length;
            document.getElementById('metric-path').textContent = data.config.honeypot_dir;
            document.getElementById('metric-path').title = data.config.honeypot_dir;
            
            // Update Event Chart
            updateChart(data.event_rate);
            
            // Update Logs Console
            updateLogsUI(data.recent_logs);
            
            // Update Incident Alerts
            updateAlertsUI(data.alerts);
        })
        .catch(err => console.error("Error fetching status API:", err));
}

function updateStatusUI(isRunning) {
    const badge = document.getElementById('status-badge');
    const badgeText = badge.querySelector('.status-text');
    const toggleBtn = document.getElementById('toggle-detector-btn');
    
    if (isRunning) {
        badge.className = 'status-badge status-active';
        badgeText.textContent = 'MONITORING';
        toggleBtn.className = 'btn btn-secondary';
        toggleBtn.innerHTML = `<i class="fa-solid fa-circle-stop"></i> Stop Monitor`;
    } else {
        badge.className = 'status-badge status-inactive';
        badgeText.textContent = 'OFFLINE';
        toggleBtn.className = 'btn btn-primary';
        toggleBtn.innerHTML = `<i class="fa-solid fa-power-off"></i> Start Monitor`;
    }
}

let configPopulated = false;
function populateConfigUI(config) {
    // Avoid resetting values if user is interacting with form
    const isFocused = document.activeElement && 
        (document.activeElement.tagName === 'INPUT' || document.activeElement.tagName === 'SELECT') &&
        document.getElementById('config-form').contains(document.activeElement);
        
    if (!isFocused && (!configPopulated || !activeDetectorState)) {
        document.getElementById('threshold').value = config.threshold;
        document.getElementById('threshold-val').textContent = config.threshold;
        
        document.getElementById('window').value = config.window;
        document.getElementById('window-val').textContent = config.window + 's';
        
        document.getElementById('entropy_threshold').value = config.entropy_threshold;
        document.getElementById('entropy-val').textContent = config.entropy_threshold;
        
        document.getElementById('response_action').value = config.response_action;
        document.getElementById('enable_notifications').checked = config.enable_notifications;
        
        configPopulated = true;
    }
}

function updateLogsUI(logs) {
    const container = document.getElementById('logs-container');
    if (!container) return;
    
    // Check if scrolled to bottom before appending
    const isScrolledToBottom = container.parentElement.scrollHeight - container.parentElement.clientHeight <= container.parentElement.scrollTop + 30;
    
    container.innerHTML = '';
    if (logs.length === 0) {
        container.innerHTML = '<div class="log-line">No console output available.</div>';
        return;
    }
    
    logs.forEach(log => {
        const line = document.createElement('div');
        line.className = 'log-line';
        
        // Highlight styles based on log content
        if (log.includes('[WARNING]') || log.includes('ACTION TAKEN:')) {
            line.classList.add('log-line-warning');
        } else if (log.includes('[ERROR]')) {
            line.classList.add('log-line-error');
        } else if (log.includes('[INFO]')) {
            line.classList.add('log-line-info');
        }
        
        line.textContent = log;
        container.appendChild(line);
    });
    
    // Auto scroll to bottom
    if (isScrolledToBottom || container.children.length <= 30) {
        container.parentElement.scrollTop = container.parentElement.scrollHeight;
    }
}

function updateAlertsUI(alerts) {
    const container = document.getElementById('alerts-container');
    const countBadge = document.getElementById('alerts-count-badge');
    if (!container) return;
    
    countBadge.textContent = alerts.length;
    
    if (alerts.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <i class="fa-solid fa-circle-check empty-icon text-success"></i>
                <p>System healthy. No suspicious activities detected in the honeypot.</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = '';
    
    // Render alerts in descending order (newest at top)
    const reversedAlerts = [...alerts].reverse();
    
    reversedAlerts.forEach((alert, index) => {
        const item = document.createElement('div');
        item.className = 'alert-item';
        
        const timestamp = new Date(alert.timestamp).toLocaleTimeString();
        const actionBadgeClass = alert.response_action === 'alert' ? 'badge-action badge-action-alert' : 'badge-action';
        
        item.innerHTML = `
            <div class="alert-content">
                <span class="alert-title"><i class="fa-solid fa-radiation"></i> ${alert.reason}</span>
                <span class="alert-desc">Offending Process: <strong>${alert.offending_process.name}</strong></span>
                <div class="alert-proc-details">
                    PID: ${alert.offending_process.pid} | Entropy: ${alert.average_entropy} | Path: ${alert.offending_process.path}
                </div>
            </div>
            <div class="alert-meta">
                <span>${timestamp}</span>
                <span class="${actionBadgeClass}">${alert.action_taken || alert.response_action}</span>
            </div>
        `;
        container.appendChild(item);
        
        // Modal Trigger logic: If the first alert (newest) is newer than what we've last seen
        if (index === 0) {
            const currentTimestamp = alert.timestamp;
            if (lastSeenAlertTimestamp && currentTimestamp !== lastSeenAlertTimestamp) {
                triggerAlertModal(alert);
            }
            lastSeenAlertTimestamp = currentTimestamp;
        }
    });
    
    // Initialize seen timestamp if it was empty
    if (!lastSeenAlertTimestamp && alerts.length > 0) {
        lastSeenAlertTimestamp = alerts[alerts.length - 1].timestamp;
    }
}

function triggerAlertModal(alert) {
    document.getElementById('modal-reason').textContent = alert.reason;
    document.getElementById('modal-process').textContent = alert.offending_process.name;
    document.getElementById('modal-pid').textContent = alert.offending_process.pid;
    document.getElementById('modal-entropy').textContent = alert.average_entropy;
    
    const actionBadge = document.getElementById('modal-action');
    actionBadge.textContent = alert.action_taken || alert.response_action;
    
    if (alert.response_action === 'alert') {
        actionBadge.className = 'badge-action badge-action-alert';
    } else {
        actionBadge.className = 'badge-action';
    }
    
    // Display Modal
    const modal = document.getElementById('alert-modal');
    modal.classList.remove('hidden');
    
    // Auto-close modal after 10 seconds to not block testing flows
    setTimeout(() => {
        modal.classList.add('hidden');
    }, 10000);
}
