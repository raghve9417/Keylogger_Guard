"""
Process Monitor Module
Monitors running processes for suspicious keylogger-like behavior.
"""

import psutil
import time
import threading
from datetime import datetime
import re

class ProcessMonitor:
    """Monitors system processes for keylogger indicators."""
    
    def __init__(self, alert_manager, logger):
        self.alert_manager = alert_manager
        self.logger = logger
        self.running = False
        self.scan_interval = 5
        
        # Suspicious process indicators
        self.suspicious_names = [
            'keylogger', 'logger', 'keylog', 'keystroke', 'keycap',
            'spyware', 'stealer', 'monitor', 'tracker', 'recorder'
        ]
        
        # Suspicious process paths
        self.suspicious_paths = [
            '/tmp/', '/var/tmp/', '/.hidden/', '/dev/shm/'
        ]
        
        # Known legitimate processes to whitelist
        self.whitelist = [
            'systemd', 'kernel', 'chrome', 'firefox', 'python', 'bash'
        ]
    
    def start_monitoring(self):
        """Start process monitoring."""
        self.running = True
        self.logger.log_event("PROCESS_MONITOR", "Process monitoring started", "info")
        
        while self.running:
            try:
                self._scan_processes()
                time.sleep(self.scan_interval)
            except Exception as e:
                self.logger.log_event("PROCESS_MONITOR", f"Error in process scan: {e}", "error")
                time.sleep(self.scan_interval)
    
    def stop_monitoring(self):
        """Stop process monitoring."""
        self.running = False
        self.logger.log_event("PROCESS_MONITOR", "Process monitoring stopped", "info")
    
    def _scan_processes(self):
        """Scan all running processes for suspicious activity."""
        suspicious_processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'create_time']):
            try:
                proc_info = proc.info
                if self._is_suspicious_process(proc_info):
                    suspicious_processes.append(proc_info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        
        # Report suspicious processes
        for proc_info in suspicious_processes:
            self._report_suspicious_process(proc_info)
    
    def _is_suspicious_process(self, proc_info):
        """Determine if a process is suspicious."""
        name = proc_info.get('name', '').lower()
        exe = proc_info.get('exe', '') or ''
        cmdline = ' '.join(proc_info.get('cmdline', []))
        
        # Skip whitelisted processes
        if any(whitelist_item in name for whitelist_item in self.whitelist):
            return False
        
        # Check for suspicious names
        if any(sus_name in name for sus_name in self.suspicious_names):
            return True
        
        # Check for suspicious paths
        if any(sus_path in exe for sus_path in self.suspicious_paths):
            return True
        
        # Check for hidden or unusual executable locations
        if exe and (exe.startswith('/.') or '/tmp/' in exe):
            return True
        
        # Check command line arguments for suspicious patterns
        suspicious_cmdline_patterns = [
            r'hook', r'keybd', r'input', r'capture', r'log.*key'
        ]
        for pattern in suspicious_cmdline_patterns:
            if re.search(pattern, cmdline, re.IGNORECASE):
                return True
        
        return False
    
    def _report_suspicious_process(self, proc_info):
        """Report a suspicious process."""
        pid = proc_info.get('pid')
        name = proc_info.get('name')
        exe = proc_info.get('exe', 'Unknown')
        
        message = f"Suspicious process detected: {name} (PID: {pid}) at {exe}"
        self.alert_manager.create_alert("PROCESS", message, "medium")
        self.logger.log_event("PROCESS_MONITOR", message, "warning")
        
        # Log additional details
        details = {
            'pid': pid,
            'name': name,
            'executable': exe,
            'cmdline': proc_info.get('cmdline', []),
            'create_time': proc_info.get('create_time')
        }
        self.logger.log_event("PROCESS_DETAILS", f"Process details: {details}", "info")