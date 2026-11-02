import sys
import os

# Add tests directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'tests'))

# Import test module functions
from test_anomaly_engine_integration import (
    test_isolation_forest_basic,
    test_isolation_forest_anomalous,
    test_rolling_zscore,
    test_macd_spike,
    test_volume_alarm_spike,
    test_volume_alarm_normal,
    test_anomaly_rules_integration,
    test_environment_defaults,
    test_tenant_isolation,
)

# Run each test
print("Running isolation_forest_basic...")
test_isolation_forest_basic()
print("Running isolation_forest_anomalous...")
test_isolation_forest_anomalous()
print("Running rolling_zscore...")
test_rolling_zscore()
print("Running macd_spike...")
test_macd_spike()
print("Running volume_alarm_spike...")
test_volume_alarm_spike()
print("Running volume_alarm_normal...")
test_volume_alarm_normal()
print("Running anomaly_rules_integration...")
test_anomaly_rules_integration()
print("Running environment_defaults...")
test_environment_defaults()
print("Running tenant_isolation...")
test_tenant_isolation()

print("\n=== ALL INTEGRATION TESTS PASSED ===")