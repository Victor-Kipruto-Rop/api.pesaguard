import re

with open(r'c:\\Users\\kipru\\pesaguard\\pesaguard_backend_pipeline\\anomaly_detection_engine.py', 'r') as f:
    content = f.read()

# Fix the compute_macd function - the body needs proper indentation
# Replace the problematic section
old_section = """def compute_macd(
    values: List[float],
    fast: int = DEFAULT_macd_fast,
    slow: int = DEFAULT_macd_slow,
    signal: int = DEFAULT_macd_signal,
) -> Tuple[Optional[float], Optional[float], Optional[float]]:
# ---------------------------------------------------------------------------# Helper: Rolling Z-score
# ---------------------------------------------------------------------------

def rolling_z_score("""

new_section = """def compute_macd(
    values: List[float],
    fast: int = DEFAULT_macd_fast,
    slow: int = DEFAULT_macd_slow,
    signal: int = DEFAULT_macd_signal,
) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    # ---------------------------------------------------------------------------# Helper: Rolling Z-score
    # ---------------------------------------------------------------------------

    if len(values) < slow + signal:
        return None, None, None

    # Calculate fast EMA (short-term)
    fast_alpha = 2.0 / (fast + 1)
    fast_ema = _ema(values[:fast], fast_alpha) if len(values) >= fast else float(values[0])

    # Calculate slow EMA (long-term)
    slow_alpha = 2.0 / (slow + 1)
    slow_ema = _ema(values[:slow], slow_alpha) if len(values) >= slow else float(values[0])

    # Recompute EMAs over full sequence for accuracy
    fast_ema = _ema(values, fast_alpha)
    slow_ema = _ema(values, slow_alpha)

    macd_line = fast_ema - slow_ema

    # Signal line EMA of MACD
    signal_alpha = 2.0 / (signal + 1)
    signal_line = _ema([macd_line], signal_alpha) if len(values) >= 1 else macd_line

    # Histogram = MACD - Signal
    histogram = macd_line - signal_line

    return macd_line, signal_line, histogram
    # ---------------------------------------------------------------------------# Helper: Rolling Z-score
    def rolling_z_score("""

if old_section in content:
    content = content.replace(old_section, new_section)
    with open(r'c:\\Users\\kipru\\pesaguard\\pesaguard_backend_pipeline\\anomaly_detection_engine.py', 'w') as f:
        f.write(content)
    print("Fixed compute_macd function!")
else:
    print("Could not find the section to replace")
    # Let's print what's around line 50
    lines = content.split('\n')
    for i in range(48, 60):
        print(f"{i+1}: {repr(lines[i])}")