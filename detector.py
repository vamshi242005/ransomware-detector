import os
import sys
import time
import math
import json
import logging
import collections
from collections import Counter
from datetime import datetime
import threading

# Third-party libraries (handled with graceful fallbacks)
try:
    import psutil
except ImportError:
    psutil = None

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("Warning: watchdog not installed. Please run: pip install watchdog")
    Observer = None
    FileSystemEventHandler = object

try:
    from plyer import notification
except ImportError:
    notification = None

# Configurations
CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
DEFAULT_CONFIG = {
    "honeypot_dir": os.path.join(os.path.dirname(os.path.abspath(__file__)), "honeypot"),
    "threshold": 8,           # Number of events
    "window": 4,              # Time window in seconds
    "entropy_threshold": 7.3, # High entropy indicates encryption
    "response_action": "alert", # "alert", "suspend", "kill"
    "enable_notifications": True
}

# Logger setup
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ransomware_detector.log")
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(sys.stdout)
    ]
)

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r') as f:
                return {**DEFAULT_CONFIG, **json.load(f)}
        except Exception:
            pass
    return DEFAULT_CONFIG.copy()

def save_config(config):
    try:
        with open(CONFIG_FILE, 'w') as f:
            json.dump(config, f, indent=4)
    except Exception as e:
        logging.error(f"Failed to save config: {e}")

# Helper: Compute Shannon Entropy
def calculate_entropy(filepath):
    try:
        if not os.path.exists(filepath) or os.path.isdir(filepath):
            return 0.0
        
        # Read a sample of bytes (e.g., 4096 bytes)
        with open(filepath, 'rb') as f:
            data = f.read(4096)
            
        if not data:
            return 0.0
            
        counts = Counter(data)
        length = len(data)
        entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
        return entropy
    except Exception as e:
        logging.debug(f"Error calculating entropy for {filepath}: {e}")
        return 0.0

# Helper: Find process holding open file handles in target dir
def get_offending_processes(target_dir):
    if not psutil:
        return []
    
    responsible_processes = []
    target_dir_abs = os.path.abspath(target_dir).lower()
    my_pid = os.getpid()
    
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            if proc.info['pid'] == my_pid:
                continue
            
            # Check open files
            open_files = proc.open_files()
            for f in open_files:
                if f.path.lower().startswith(target_dir_abs):
                    responsible_processes.append({
                        "pid": proc.info['pid'],
                        "name": proc.info['name'],
                        "path": proc.exe() if hasattr(proc, 'exe') else 'Unknown'
                    })
                    break
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
            
    return responsible_processes

class RansomwareHandler(FileSystemEventHandler):
    def __init__(self, config, on_alert_callback=None):
        self.config = config
        self.on_alert_callback = on_alert_callback
        self.events = collections.deque()
        self.triggered = False
        self.lock = threading.Lock()
        
    def _is_suspicious_extension(self, path):
        suspicious_exts = ['.locked', '.encrypted', '.crypt', '.enc', '.ransom', '.wry', '.locky']
        _, ext = os.path.splitext(path.lower())
        return ext in suspicious_exts

    def _is_ransom_note(self, path):
        filename = os.path.basename(path).lower()
        notes = ['readme.txt', 'how_to_decrypt.txt', 'decrypt_instructions.txt', 'ransom.txt']
        return any(note in filename for note in notes)

    def _record_event(self, event_path, event_type):
        with self.lock:
            now = time.time()
            self.events.append((now, event_path, event_type))
            
            # Purge events outside the window
            while self.events and now - self.events[0][0] > self.config["window"]:
                self.events.popleft()
                
            # If threshold breached, analyze and alert
            if len(self.events) >= self.config["threshold"]:
                self.trigger_alert(reason=f"High-velocity file activity ({len(self.events)} events in {self.config['window']}s)")

    def trigger_alert(self, reason, offending_proc=None):
        if self.triggered:
            # Prevent cascading alerts within a short window
            return
        
        self.triggered = True
        
        # Determine the offending process if not provided
        if not offending_proc:
            procs = get_offending_processes(self.config["honeypot_dir"])
            if procs:
                offending_proc = procs[0]
            else:
                offending_proc = {"pid": "Unknown", "name": "Unknown", "path": "Unknown"}
                
        # Calculate recent file entropy if possible
        entropy_values = []
        recent_files = list(set([evt[1] for evt in self.events if os.path.exists(evt[1])]))
        for f in recent_files[:5]:
            entropy_values.append(calculate_entropy(f))
            
        avg_entropy = sum(entropy_values) / len(entropy_values) if entropy_values else 0.0
        
        alert_data = {
            "timestamp": datetime.now().isoformat(),
            "event": "ALERT",
            "reason": reason,
            "offending_process": offending_proc,
            "average_entropy": round(avg_entropy, 2),
            "response_action": self.config["response_action"],
            "files_affected_count": len(self.events)
        }
        
        # Log to file in a structured JSON layout
        log_msg = f"[ALERT_JSON] {json.dumps(alert_data)}"
        logging.warning(log_msg)
        
        # Execute Response Action
        action_taken = "Logged Alert"
        pid = offending_proc.get("pid")
        
        if pid and pid != "Unknown" and psutil:
            try:
                proc = psutil.Process(pid)
                if self.config["response_action"] == "kill":
                    proc.kill()
                    action_taken = f"Killed Process (PID {pid})"
                    logging.warning(f"ACTION TAKEN: {action_taken}")
                elif self.config["response_action"] == "suspend":
                    proc.suspend()
                    action_taken = f"Suspended Process (PID {pid})"
                    logging.warning(f"ACTION TAKEN: {action_taken}")
            except Exception as e:
                action_taken = f"Response action failed: {str(e)}"
                logging.error(action_taken)
                
        alert_data["action_taken"] = action_taken
        
        # Trigger OS Desktop Notification
        if self.config["enable_notifications"] and notification:
            try:
                notification.notify(
                    title="⚠️ RANSOMWARE ALERT! ⚠️",
                    message=f"Activity: {reason}\nProcess: {offending_proc['name']} (PID: {pid})\nAction: {action_taken}",
                    app_name="Ransomware Detector",
                    timeout=8
                )
            except Exception as e:
                logging.error(f"Desktop notification failed: {e}")
                
        if self.on_alert_callback:
            self.on_alert_callback(alert_data)
            
        # Reset alert trigger flag after a short delay
        threading.Thread(target=self._reset_trigger_delay).start()
        
    def _reset_trigger_delay(self):
        time.sleep(10)
        with self.lock:
            self.triggered = False
            self.events.clear()

    # Watchdog Handlers
    def on_modified(self, event):
        if event.is_directory:
            return
        
        # Skip checking the log file or config files
        if event.src_path.endswith('.log') or event.src_path.endswith('.json'):
            return
            
        # Perform Shannon Entropy verification if rate is rising
        entropy = calculate_entropy(event.src_path)
        if entropy > self.config["entropy_threshold"]:
            # High entropy modification is immediately suspicious
            self.trigger_alert(reason=f"High entropy file write detected ({event.src_path}, Entropy: {round(entropy, 2)})")
            
        self._record_event(event.src_path, "modified")

    def on_created(self, event):
        if event.is_directory:
            return
            
        if self._is_ransom_note(event.src_path):
            self.trigger_alert(reason=f"Ransom note dropped ({os.path.basename(event.src_path)})")
            
        self._record_event(event.src_path, "created")

    def on_moved(self, event):
        if event.is_directory:
            return
            
        if self._is_suspicious_extension(event.dest_path):
            self.trigger_alert(reason=f"Suspicious file rename/extension change ({os.path.basename(event.dest_path)})")
            
        self._record_event(event.dest_path, "moved")


class DetectorAgent:
    def __init__(self, config=None):
        self.config = config or load_config()
        self.observer = None
        self.handler = None
        self.is_running = False
        
    def start(self, on_alert_callback=None):
        if self.is_running:
            return False
            
        # Ensure Honeypot Directory Exists
        if not os.path.exists(self.config["honeypot_dir"]):
            os.makedirs(self.config["honeypot_dir"])
            logging.info(f"Created honeypot directory at {self.config['honeypot_dir']}")
            
        if not Observer:
            logging.error("Cannot start. watchdog dependency missing.")
            return False
            
        self.handler = RansomwareHandler(self.config, on_alert_callback)
        self.observer = Observer()
        self.observer.schedule(self.handler, path=self.config["honeypot_dir"], recursive=True)
        self.observer.start()
        self.is_running = True
        logging.info(f"Detector observer started on: {self.config['honeypot_dir']}")
        return True
        
    def stop(self):
        if not self.is_running:
            return False
            
        if self.observer:
            self.observer.stop()
            self.observer.join()
            
        self.is_running = False
        logging.info("Detector observer stopped.")
        return True

if __name__ == "__main__":
    logging.info("Starting standalone Ransomware Detector Agent...")
    agent = DetectorAgent()
    agent.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        agent.stop()
        logging.info("Exiting...")
