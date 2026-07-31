import sys
sys.path.insert(0, '.')
from agent.event_shipper import get_shipper
import time
s = get_shipper()
print('Enabled:', s.enabled)
print('URL:', s.server_url)
s.ship('alert', {
    'id': 't1',
    'alert_type': 'TRANSFER_BLOCKED',
    'risk_score': 100,
    'severity': 'HIGH',
    'os_user': 'MTuser04',
    'file_name': 'test.txt',
    'file_path': 'E:/test.txt',
    'message': 'test',
    'status': 'OPEN',
    'hostname': 'AGENT',
    'ip_address': '10.0.0.12',
    'mac_address': 'AA:BB:CC:DD:EE:FF',
    'timestamp': '08-07-2026 11:00:00'
})
time.sleep(4)
print('Done')
