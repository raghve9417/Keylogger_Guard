"""
Alert Manager Module
Manages security alerts with different severity levels and notification handling.
"""

from datetime import datetime, timedelta
import threading
from collections import deque
from colorama import Fore, Style

class AlertManager:
    """Manages security alerts and notifications."""
    
    def __init__(self, logger):
        self.logger = logger
        self.alerts = deque(maxlen=100)  # Keep last 100 alerts
        self.lock = threading.Lock()
        
        # Alert level colors
        self.colors = {
            'low': Fore.CYAN,
            'medium': Fore.YELLOW,
            'high': Fore.RED,
            'critical': Fore.MAGENTA
        }
    
    def create_alert(self, alert_type, message, level="medium"):
        """Create a new security alert."""
        timestamp = datetime.now()
        
        alert = {
            'id': f"{alert_type}_{timestamp.strftime('%Y%m%d_%H%M%S')}",
            'type': alert_type,
            'message': message,
            'level': level,
            'timestamp': timestamp.isoformat(),
            'acknowledged': False
        }
        
        with self.lock:
            self.alerts.append(alert)
        
        # Log the alert
        self.logger.log_event("ALERT", f"[{level.upper()}] {alert_type}: {message}", level)
        
        # Display alert in console
        self._display_alert(alert)
        
        return alert['id']
    
    def _display_alert(self, alert):
        """Display alert in console with color coding."""
        color = self.colors.get(alert['level'], Fore.WHITE)
        level_text = alert['level'].upper()
        timestamp = datetime.fromisoformat(alert['timestamp']).strftime('%H:%M:%S')
        
        print(f"\n{color}🚨 [{level_text}] ALERT at {timestamp}:{Style.RESET_ALL}")
        print(f"{color}   Type: {alert['type']}{Style.RESET_ALL}")
        print(f"{color}   Message: {alert['message']}{Style.RESET_ALL}")
        
        if alert['level'] in ['high', 'critical']:
            print(f"{Fore.RED}   ⚠️  IMMEDIATE ATTENTION REQUIRED ⚠️{Style.RESET_ALL}")
    
    def get_recent_alerts(self, count=10, level_filter=None):
        """Get recent alerts with optional level filtering."""
        with self.lock:
            alerts_list = list(self.alerts)
        
        # Filter by level if specified
        if level_filter:
            alerts_list = [alert for alert in alerts_list if alert['level'] == level_filter]
        
        # Return most recent alerts
        return list(reversed(alerts_list))[-count:]
    
    def acknowledge_alert(self, alert_id):
        """Acknowledge an alert."""
        with self.lock:
            for alert in self.alerts:
                if alert['id'] == alert_id:
                    alert['acknowledged'] = True
                    self.logger.log_event("ALERT", f"Alert acknowledged: {alert_id}", "info")
                    return True
        return False
    
    def get_alert_summary(self, hours=24):
        """Get alert summary for the specified time period."""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        recent_alerts = []
        
        with self.lock:
            for alert in self.alerts:
                alert_time = datetime.fromisoformat(alert['timestamp'])
                if alert_time >= cutoff_time:
                    recent_alerts.append(alert)
        
        # Count by level
        summary = {
            'total': len(recent_alerts),
            'by_level': {'low': 0, 'medium': 0, 'high': 0, 'critical': 0},
            'by_type': {},
            'unacknowledged': 0
        }
        
        for alert in recent_alerts:
            # Count by level
            level = alert.get('level', 'medium')
            if level in summary['by_level']:
                summary['by_level'][level] += 1
            
            # Count by type
            alert_type = alert.get('type', 'unknown')
            summary['by_type'][alert_type] = summary['by_type'].get(alert_type, 0) + 1
            
            # Count unacknowledged
            if not alert.get('acknowledged', False):
                summary['unacknowledged'] += 1
        
        return summary
    
    def clear_alerts(self):
        """Clear all alerts."""
        with self.lock:
            self.alerts.clear()
        self.logger.log_event("ALERT", "All alerts cleared", "info")
    
    def export_alerts(self, filename, hours=24):
        """Export alerts to a file."""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        alerts_to_export = []
        
        with self.lock:
            for alert in self.alerts:
                alert_time = datetime.fromisoformat(alert['timestamp'])
                if alert_time >= cutoff_time:
                    alerts_to_export.append(alert)
        
        try:
            with open(filename, 'w') as f:
                f.write(f"# Security Alerts Export - {datetime.now().isoformat()}\n")
                f.write(f"# Time period: Last {hours} hours\n")
                f.write(f"# Total alerts: {len(alerts_to_export)}\n\n")
                
                for alert in alerts_to_export:
                    f.write(f"Alert ID: {alert['id']}\n")
                    f.write(f"Type: {alert['type']}\n")
                    f.write(f"Level: {alert['level']}\n")
                    f.write(f"Timestamp: {alert['timestamp']}\n")
                    f.write(f"Message: {alert['message']}\n")
                    f.write(f"Acknowledged: {alert['acknowledged']}\n")
                    f.write("-" * 50 + "\n\n")
            
            return True
        except IOError as e:
            self.logger.log_event("ALERT", f"Error exporting alerts: {e}", "error")
            return False