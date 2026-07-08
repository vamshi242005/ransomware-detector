import os
import sys
import json
import logging
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, render_template, request

# Adjust path to import local modules
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from detector import DetectorAgent, load_config, save_config, LOG_FILE
import simulator

app = Flask(__name__, template_folder='templates', static_folder='static')

# Global reference to detector agent
detector_agent = DetectorAgent()
alert_cache = []

def on_alert_callback(alert_data):
    # Store alerts in memory for instant API queries
    alert_cache.append(alert_data)
    # Keep only last 100 alerts in memory
    if len(alert_cache) > 100:
        alert_cache.pop(0)

# Load existing alerts from log on startup
def load_alerts_from_log():
    global alert_cache
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, 'r') as f:
                lines = f.readlines()
            for line in lines[-200:]: # Read last 200 lines
                if "[ALERT_JSON]" in line:
                    parts = line.split("[ALERT_JSON]")
                    if len(parts) > 1:
                        try:
                            alert_data = json.loads(parts[1].strip())
                            alert_cache.append(alert_data)
                        except json.JSONDecodeError:
                            pass
        except Exception as e:
            print(f"Error loading alerts from log: {e}")

# Load initial alerts
load_alerts_from_log()

# Index page
@app.route('/')
def index():
    return render_template('index.html')

# Get current status, config, and alerts
@app.route('/api/status', methods=['GET'])
def get_status():
    logs = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, 'r') as f:
                # Read last 30 log lines
                lines = f.readlines()
                # Clean up and filter raw JSON logs from display
                for line in lines[-35:]:
                    if "[ALERT_JSON]" not in line:
                        logs.append(line.strip())
        except Exception:
            logs = ["Error reading log file"]
            
    # Calculate event rate
    event_rate = 0
    if detector_agent.is_running and detector_agent.handler:
        with detector_agent.handler.lock:
            # Clean expired events before counting
            now = time.time()
            while detector_agent.handler.events and now - detector_agent.handler.events[0][0] > detector_agent.config["window"]:
                detector_agent.handler.events.popleft()
            event_rate = len(detector_agent.handler.events)
            
    # Count decoy files currently in honeypot
    honeypot_files_count = 0
    honeypot_dir = detector_agent.config["honeypot_dir"]
    if os.path.exists(honeypot_dir):
        try:
            honeypot_files_count = len([f for f in os.listdir(honeypot_dir) if os.path.isfile(os.path.join(honeypot_dir, f))])
        except Exception:
            pass

    return jsonify({
        "is_running": detector_agent.is_running,
        "config": detector_agent.config,
        "event_rate": event_rate,
        "honeypot_files_count": honeypot_files_count,
        "recent_logs": logs[-25:],
        "alerts": alert_cache[-25:] # Return last 25 alerts
    })

# Configure detector settings
@app.route('/api/config', methods=['POST'])
def update_config():
    data = request.json
    if not data:
        return jsonify({"success": False, "error": "Invalid request"}), 400
        
    config = detector_agent.config
    
    # Validate and update configuration parameters
    try:
        if "threshold" in data:
            config["threshold"] = max(1, int(data["threshold"]))
        if "window" in data:
            config["window"] = max(1, int(data["window"]))
        if "entropy_threshold" in data:
            config["entropy_threshold"] = max(0.0, min(8.0, float(data["entropy_threshold"])))
        if "response_action" in data:
            if data["response_action"] in ["alert", "suspend", "kill"]:
                config["response_action"] = data["response_action"]
        if "enable_notifications" in data:
            config["enable_notifications"] = bool(data["enable_notifications"])
            
        save_config(config)
        
        # If running, restart to apply configurations
        if detector_agent.is_running:
            detector_agent.stop()
            detector_agent.start(on_alert_callback)
            
        return jsonify({"success": True, "config": config})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

# Toggle detector daemon
@app.route('/api/control', methods=['POST'])
def control_detector():
    data = request.json
    action = data.get("action")
    
    if action == "start":
        if detector_agent.is_running:
            return jsonify({"success": True, "message": "Already running"})
        success = detector_agent.start(on_alert_callback)
        if success:
            return jsonify({"success": True, "message": "Detector started successfully"})
        else:
            return jsonify({"success": False, "error": "Failed to start detector. Check dependencies."})
            
    elif action == "stop":
        if not detector_agent.is_running:
            return jsonify({"success": True, "message": "Already stopped"})
        success = detector_agent.stop()
        if success:
            return jsonify({"success": True, "message": "Detector stopped successfully"})
        else:
            return jsonify({"success": False, "error": "Failed to stop detector"})
            
    return jsonify({"success": False, "error": "Invalid action"}), 400

# Run attack simulation script in background threads
@app.route('/api/simulator', methods=['POST'])
def run_simulation():
    data = request.json
    mode = data.get("mode")
    
    if mode not in ["populate", "attack_rename", "attack_encrypt", "attack_note", "attack_all", "clean"]:
        return jsonify({"success": False, "error": "Invalid simulation mode"}), 400
        
    def run_thread():
        try:
            if mode == "populate":
                simulator.populate()
            elif mode == "attack_rename":
                simulator.attack_rename()
            elif mode == "attack_encrypt":
                simulator.attack_encrypt()
            elif mode == "attack_note":
                simulator.attack_note()
            elif mode == "attack_all":
                simulator.clean()
                simulator.populate()
                time.sleep(1.5)
                simulator.attack_encrypt()
                time.sleep(0.5)
                simulator.attack_rename()
                time.sleep(0.5)
                simulator.attack_note()
            elif mode == "clean":
                simulator.clean()
        except Exception as e:
            logging.error(f"Simulator thread error in mode {mode}: {e}")
            
    threading.Thread(target=run_thread).start()
    return jsonify({"success": True, "message": f"Simulator mode '{mode}' triggered in background."})

if __name__ == '__main__':
    # Automatically start detector on app startup
    detector_agent.start(on_alert_callback)
    
    print("\n=======================================================")
    print(" Ransomware Detection System Web Dashboard Dashboard")
    print(" Running on: http://127.0.0.1:5000")
    print("=======================================================\n")
    
    app.run(host='127.0.0.1', port=5000, debug=False)
