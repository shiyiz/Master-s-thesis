#!/usr/bin/env python3
"""
plot_sensors.py
Two grouped plots: normal sensors and anomalous sensors.
- Data before March 1 removed
- X-axis shows month name (Mar 01, Mar 15 etc.)
- Hourly means; the line is broken where a sensor has no data for > 3 h
- Node .181 cleaned as in the LSTM evaluation (data before 2026-04-03 21:40 removed,
  incl. the 33.5 h run of zero readings)
- High-contrast distinct colors

Usage: python plot_sensors.py
"""

import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import glob
import os

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # v2/ repo root
SENSORS_DIR = os.path.join(_REPO, "UIA_IOT_IDS", "dataset", "AD_Dataset")
OUT_DIR     = os.path.join(_REPO, "results", "Sensors")
os.makedirs(OUT_DIR, exist_ok=True)
CUTOFF_DATE  = "2026-03-01"
CUTOFF_END   = "2026-04-13"
GAP_BREAK    = pd.Timedelta(hours=3)   # no line across gaps longer than this

# same cleaning as Training_Scripts/LSTM/lstm_anomaly_iot_v2.py (SENSOR_FIXES)
SENSOR_FIXES = {"192.168.1.181": {"start": "2026-04-03 21:40:00"}}

SENSOR_TYPES = {
    "192.168.1.115": "normal",
    "192.168.1.116": "anomaly",
    "192.168.1.127": "normal",
    "192.168.1.128": "anomaly",
    "192.168.1.156": "anomaly",
    "192.168.1.161": "normal",
    "192.168.1.162": "anomaly",
    "192.168.1.170": "anomaly",
    "192.168.1.173": "normal",
    "192.168.1.180": "normal",
    "192.168.1.181": "anomaly",
    "192.168.1.231": "anomaly",
}

# Fixed colour per node (same colours as the figures in the data article)
NODE_COLORS = {
    "192.168.1.115": "#E63946", "192.168.1.127": "#FF9800", "192.168.1.161": "#00BCD4",
    "192.168.1.173": "#8BC34A", "192.168.1.180": "#1D3557",
    "192.168.1.156": "#9C27B0", "192.168.1.170": "#3F51B5", "192.168.1.181": "#795548",
    "192.168.1.231": "#009688",
}

# High-contrast, visually distinct colors (fallback for other nodes)
COLORS = [
    "#E63946",  # vivid red
    "#2196F3",  # strong blue
    "#FF9800",  # orange
    "#4CAF50",  # green
    "#9C27B0",  # purple
    "#00BCD4",  # cyan
    "#FF5722",  # deep orange
    "#3F51B5",  # indigo
    "#8BC34A",  # light green
    "#F06292",  # pink
    "#795548",  # brown
    "#009688",  # teal
]


def load_sensor(filepath, ip=None):
    df = pd.read_csv(filepath)
    df["timestamp"] = pd.to_datetime(df["timestamp"], format="mixed")
    df = df[(df["timestamp"] >= CUTOFF_DATE) & (df["timestamp"] <= CUTOFF_END)]
    fix = SENSOR_FIXES.get(ip)
    if fix and fix.get("start"):
        df = df[df["timestamp"] >= pd.Timestamp(fix["start"])]
    df = df.sort_values("timestamp").reset_index(drop=True)
    # Resample to hourly mean for smooth lines — skip if too sparse
    df_indexed = df.set_index("timestamp")
    resampled = df_indexed[["temperature", "humidity"]].resample("1h").mean()
    # Only use resampled if enough data points — otherwise keep raw
    if resampled.dropna(how="all").shape[0] >= 5:
        df = resampled.reset_index()
    else:
        df = df[["timestamp", "temperature", "humidity"]]
    return df


def break_gaps(d):
    """Insert a NaN row after every gap longer than GAP_BREAK, so matplotlib
    does not draw a straight line across periods without data."""
    d = d.sort_values("timestamp").reset_index(drop=True)
    gaps = d["timestamp"].diff() > GAP_BREAK
    if not gaps.any():
        return d
    breaks = d.loc[gaps, ["timestamp"]].copy()
    breaks["timestamp"] = breaks["timestamp"] - pd.Timedelta(seconds=1)
    return (pd.concat([d, breaks], ignore_index=True)
              .sort_values("timestamp").reset_index(drop=True))


def format_xaxis(ax):
    ax.xaxis.set_major_locator(mdates.WeekdayLocator(byweekday=mdates.MO))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %d"))
    ax.xaxis.set_minor_locator(mdates.DayLocator())
    ax.tick_params(axis="x", labelsize=8, rotation=30)


def plot_group(sensor_list, title, output_file):
    fig, (ax_t, ax_h) = plt.subplots(2, 1, figsize=(16, 9),
                                      sharex=False, facecolor="white")
    fig.suptitle(title, fontsize=14, fontweight="bold", y=0.98)

    for ip, df, color in sensor_list:
        short = ip.split(".")[-1]
        label = f"192.168.1.{short}"

        # Drop empty hours, but break the line where data is missing > GAP_BREAK
        temp_df = break_gaps(df.dropna(subset=["temperature"]))
        hum_df  = break_gaps(df.dropna(subset=["humidity"]))

        ax_t.plot(temp_df["timestamp"], temp_df["temperature"],
                  color=color, linewidth=1.4, alpha=0.9,
                  label=label, solid_capstyle="round",
                  solid_joinstyle="round")

        ax_h.plot(hum_df["timestamp"], hum_df["humidity"],
                  color=color, linewidth=1.4, alpha=0.9,
                  label=label, solid_capstyle="round",
                  solid_joinstyle="round")

    for ax, ylabel, subtitle in [
        (ax_t, "Temperature (°C)", "Temperature"),
        (ax_h, "Humidity (%)",     "Humidity"),
    ]:
        ax.set_ylabel(ylabel, fontsize=10)
        ax.set_title(subtitle, fontsize=11, pad=5, loc="left",
                     color="#444")
        format_xaxis(ax)
        ax.tick_params(axis="y", labelsize=9)
        ax.grid(True, alpha=0.15, linewidth=0.6, color="#888")
        ax.grid(True, which="minor", alpha=0.07, linewidth=0.4, color="#aaa")
        ax.spines[["top", "right"]].set_visible(False)
        ax.spines["left"].set_color("#ccc")
        ax.spines["bottom"].set_color("#ccc")
        ax.set_facecolor("#fafafa")

        ncol = min(len(sensor_list), 5)
        # legend above the plot area (right of the subtitle), so it never covers data
        ax.legend(loc="lower right", bbox_to_anchor=(1.0, 1.0), fontsize=8, ncol=ncol,
                  framealpha=0.0, edgecolor="none", borderaxespad=0.2,
                  handlelength=2, columnspacing=1)

    plt.tight_layout(rect=[0, 0, 1, 0.97])
    plt.savefig(output_file, dpi=150, bbox_inches="tight",
                facecolor="white")
    print(f"Saved: {output_file}")


# Load all files
files = sorted([f for f in glob.glob(os.path.join(SENSORS_DIR, "**", "sensor_*.csv"), recursive=True)
                if not os.path.basename(f).startswith("sensor_all")])
normal_sensors  = []
anomaly_sensors = []

color_idx = 0
for filepath in files:
    fname = os.path.basename(filepath)
    ip    = fname.replace("sensor_", "").replace(".csv", "").replace("_", ".")
    stype = SENSOR_TYPES.get(ip, "unknown")
    color = NODE_COLORS.get(ip, COLORS[color_idx % len(COLORS)])
    color_idx += 1

    df = load_sensor(filepath, ip)
    if len(df) == 0:
        print(f"  Skipping {ip} — no data in range at all")
        continue

    if stype == "normal":
        normal_sensors.append((ip, df, color))
    else:
        anomaly_sensors.append((ip, df, color))

print(f"Normal:  {[s[0] for s in normal_sensors]}")
print(f"Anomaly: {[s[0] for s in anomaly_sensors]}")

plot_group(
    normal_sensors,
    "Normal IoT Sensors — Temperature & Humidity",
    os.path.join(OUT_DIR, "sensors_normal.png")
)

plot_group(
    anomaly_sensors,
    "Anomalous IoT Sensors — Temperature & Humidity",
    os.path.join(OUT_DIR, "sensors_anomaly.png")
)
