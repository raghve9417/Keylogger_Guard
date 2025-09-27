"""
Keylogger Simulator Module
Safe simulation of keylogger-like behavior for testing detection capabilities.
"""

import os
import time
import threading
import random
from datetime import datetime

class KeyloggerSimulator:
    """Simulates keylogger behavior for testing detection systems."""
    
    def __init__(self, logger):
        self.logger = logger
        self.simulation_running = False
        
    def simulate_keylogger_activity(self):
        """Run a comprehensive simulation of keylogger activities."""
        print("Starting keylogger simulation for testing detection...")
        self.simulation_running = True
        
        # Run different simulation activities
        simulations = [
            ("Suspicious Process", self._simulate_suspicious_process),
            ("File Logging", self._simulate_file_logging),
            ("Network Activity", self._simulate_network_activity),
            ("Hidden Files", self._simulate_hidden_files)
        ]
        
        threads = []
        for name, sim_func in simulations:
            thread = threading.Thread(target=sim_func, name=f"Sim_{name}")
            threads.append(thread)
            thread.start()
            print(f"Started simulation: {name}")
        
        # Run simulation for 30 seconds
        time.sleep(30)
        
        # Stop simulation
        self.simulation_running = False
        for thread in threads:
            thread.join(timeout=5)
        
        print("Keylogger simulation completed.")
        self.logger.log_event("SIMULATOR", "Keylogger simulation completed", "info")
    
    def _simulate_suspicious_process(self):
        """Simulate a process with suspicious characteristics."""
        # Create a temporary script that mimics suspicious behavior
        script_path = "/tmp/.hidden_keylogger.py"
        
        script_content = '''#!/usr/bin/env python3
import time
import sys

# Simulate a process that looks like a keylogger
print("Simulated keylogger process running...")
while True:
    time.sleep(1)
    # This is just a harmless simulation
    pass
'''
        
        try:
            # Write the script
            with open(script_path, 'w') as f:
                f.write(script_content)
            
            # Make it executable
            os.chmod(script_path, 0o755)
            
            self.logger.log_event("SIMULATOR", f"Created suspicious process simulation at {script_path}", "info")
            
            # Let it exist for the detection to find
            time.sleep(20)
            
            # Clean up
            if os.path.exists(script_path):
                os.remove(script_path)
                
        except Exception as e:
            self.logger.log_event("SIMULATOR", f"Error in process simulation: {e}", "error")
    
    def _simulate_file_logging(self):
        """Simulate suspicious file logging behavior."""
        log_files = [
            "/tmp/keystrokes.log",
            "/tmp/.hidden_input.txt",
            "/tmp/user_activity.dat"
        ]
        
        for log_file in log_files:
            if not self.simulation_running:
                break
                
            try:
                # Simulate keystroke logging
                with open(log_file, 'w') as f:
                    f.write(f"# Simulated keylogger output - {datetime.now()}\n")
                    
                    # Write fake keystroke data
                    fake_keystrokes = [
                        "[2025-09-27 10:30:15] Key: a",
                        "[2025-09-27 10:30:16] Key: b",
                        "[2025-09-27 10:30:17] Key: c",
                        "[2025-09-27 10:30:18] Username: testuser",
                        "[2025-09-27 10:30:19] Password: ********",
                        "[2025-09-27 10:30:20] Typed: hello world"
                    ]
                    
                    for keystroke in fake_keystrokes:
                        if not self.simulation_running:
                            break
                        f.write(keystroke + "\n")
                        f.flush()
                        time.sleep(1)
                
                self.logger.log_event("SIMULATOR", f"Created suspicious log file: {log_file}", "info")
                
                # Let the file exist for detection
                time.sleep(5)
                
                # Clean up
                if os.path.exists(log_file):
                    os.remove(log_file)
                    
            except Exception as e:
                self.logger.log_event("SIMULATOR", f"Error in file logging simulation: {e}", "error")
    
    def _simulate_network_activity(self):
        """Simulate suspicious network activity patterns."""
        # This is a placeholder for network simulation
        # In a real implementation, you might create fake network connections
        
        self.logger.log_event("SIMULATOR", "Simulating suspicious network patterns", "info")
        
        # Simulate periodic data transmission
        for i in range(10):
            if not self.simulation_running:
                break
                
            # Log fake network activity
            fake_activity = f"Simulated data transmission #{i+1} to suspicious endpoint"
            self.logger.log_event("SIMULATOR", fake_activity, "info")
            time.sleep(2)
    
    def _simulate_hidden_files(self):
        """Simulate creation of hidden files with suspicious names."""
        hidden_files = [
            "/tmp/.keylog",
            "/tmp/.input_capture",
            "/tmp/.secret_data"
        ]
        
        for hidden_file in hidden_files:
            if not self.simulation_running:
                break
                
            try:
                # Create hidden file with suspicious content
                with open(hidden_file, 'w') as f:
                    f.write(f"# Hidden file created at {datetime.now()}\n")
                    f.write("Simulated sensitive data capture\n")
                    f.write("This is a test file for detection\n")
                
                self.logger.log_event("SIMULATOR", f"Created hidden file: {hidden_file}", "info")
                
                # Let it exist for detection
                time.sleep(3)
                
                # Clean up
                if os.path.exists(hidden_file):
                    os.remove(hidden_file)
                    
            except Exception as e:
                self.logger.log_event("SIMULATOR", f"Error creating hidden file: {e}", "error")
    
    def stop_simulation(self):
        """Stop all simulation activities."""
        self.simulation_running = False
        self.logger.log_event("SIMULATOR", "Keylogger simulation stopped", "info")