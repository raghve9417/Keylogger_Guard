"""
Security Logger Module
Handles logging of security events with timestamps and severity levels.
"""

import os
import json
from datetime import datetime
import threading

class SecurityLogger:
    """Centralized logging system for security events."""
    
    def __init__(self, log_file="security_events.log"):
        self.log_file = log_file
        self.lock = threading.Lock()
        self._ensure_log_file()
    
    def _ensure_log_file(self):
        """Ensure the log file exists."""
        if not os.path.exists(self.log_file):
            with open(self.log_file, 'w') as f:
                f.write("# Cybersecurity Detection System Log\n")
                f.write(f"# Started: {datetime.now().isoformat()}\n\n")
    
    def log_event(self, source, message, level="info"):
        """Log a security event with timestamp and metadata."""
        timestamp = datetime.now().isoformat()
        
        log_entry = {
            "timestamp": timestamp,
            "source": source,
            "level": level,
            "message": message
        }
        
        with self.lock:
            try:
                with open(self.log_file, 'a') as f:
                    f.write(json.dumps(log_entry) + '\n')
            except IOError as e:
                print(f"Error writing to log file: {e}")
    
    def get_recent_logs(self, count=10, level_filter=None):
        """Get recent log entries."""
        logs = []
        
        try:
            with open(self.log_file, 'r') as f:
                lines = f.readlines()
                
            # Parse JSON log entries
            for line in reversed(lines):
                line = line.strip()
                if line and not line.startswith('#'):
                    try:
                        log_entry = json.loads(line)
                        if level_filter is None or log_entry.get('level') == level_filter:
                            logs.append(log_entry)
                            if len(logs) >= count:
                                break
                    except json.JSONDecodeError:
                        continue
                        
        except IOError:
            pass
        
        return logs
    
    def clear_logs(self):
        """Clear all log entries (keep header)."""
        with self.lock:
            try:
                with open(self.log_file, 'w') as f:
                    f.write("# Cybersecurity Detection System Log\n")
                    f.write(f"# Cleared: {datetime.now().isoformat()}\n\n")
            except IOError as e:
                print(f"Error clearing log file: {e}")
    
    def export_logs(self, output_file, start_time=None, end_time=None):
        """Export logs to a file with optional time filtering."""
        filtered_logs = []
        
        try:
            with open(self.log_file, 'r') as f:
                lines = f.readlines()
                
            for line in lines:
                line = line.strip()
                if line and not line.startswith('#'):
                    try:
                        log_entry = json.loads(line)
                        log_time = datetime.fromisoformat(log_entry['timestamp'])
                        
                        # Apply time filtering
                        if start_time and log_time < start_time:
                            continue
                        if end_time and log_time > end_time:
                            continue
                            
                        filtered_logs.append(log_entry)
                    except (json.JSONDecodeError, ValueError):
                        continue
            
            # Write filtered logs to output file
            with open(output_file, 'w') as f:
                f.write(f"# Security Event Export - {datetime.now().isoformat()}\n")
                f.write(f"# Total events: {len(filtered_logs)}\n\n")
                for log_entry in filtered_logs:
                    f.write(json.dumps(log_entry, indent=2) + '\n\n')
                    
        except IOError as e:
            print(f"Error exporting logs: {e}")
            return False
        
        return True