import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output
import pandas as pd
import sqlite3

LOG_FILE = "network_traffic.log"
DB_FILE = "sentinel.db"

app = dash.Dash(__name__, suppress_callback_exceptions=True)

app.layout = html.Div([
    html.H1("Home Network Monitor - v0.3"),
    
    dcc.Interval(
        id='interval-component',
        interval=5*1000,  # 5 seconds
        n_intervals=0
    ),
    
    # Start with the 'tab-alerts' as the default
    dcc.Tabs(id="tabs-main", value='tab-alerts', children=[
        dcc.Tab(label='Security Alerts', value='tab-alerts'),
        dcc.Tab(label='Discovered Devices', value='tab-devices'),
        dcc.Tab(label='Live Traffic', value='tab-traffic'),
    ]),
    
    html.Div(id='tabs-content')
])

# --- Callback for Tabs ---
@app.callback(
    Output('tabs-content', 'children'),
    Input('tabs-main', 'value')
)
def render_tab_content(tab):
    if tab == 'tab-alerts':
        # --- NEW Alerts Tab ---
        return html.Div([
            html.H3('Security Alerts (Newest First)'),
            dash_table.DataTable(
                id='alerts-table',
                columns=[
                    {"name": "Timestamp", "id": "timestamp"},
                    {"name": "Severity", "id": "severity"},
                    {"name": "Description", "id": "description"},
                    {"name": "Source IP", "id": "src_ip"},
                    {"name": "Dest IP", "id": "dst_ip"},
                    {"name": "Dest Port", "id": "dst_port"},
                    {"name": "Protocol", "id": "protocol"},
                ],
                sort_action="native",
                page_size=20,
                # Style rows based on severity
                style_data_conditional=[
                    {
                        'if': {'filter_query': '{severity} = "CRITICAL"'},
                        'backgroundColor': '#850000',
                        'color': 'white'
                    },
                    {
                        'if': {'filter_query': '{severity} = "Medium"'},
                        'backgroundColor': '#a18800',
                        'color': 'white'
                    }
                ]
            )
        ])
    elif tab == 'tab-devices':
        return html.Div([
            html.H3('Discovered Network Devices'),
            dash_table.DataTable(
                id='device-table',
                columns=[
                    {"name": "MAC Address", "id": "mac"},
                    {"name": "Manufacturer", "id": "manufacturer"},
                    {"name": "First Seen", "id": "first_seen"},
                    {"name": "Last Seen", "id": "last_seen"},
                ],
                sort_action="native",
                page_size=15,
            )
        ])
    elif tab == 'tab-traffic':
        return html.Div([
            html.H3('Real-time Network Traffic Log'),
            dash_table.DataTable(
                id='live-traffic-table',
                columns=[
                    {"name": "Timestamp", "id": "timestamp"},
                    {"name": "Protocol", "id": "protocol"},
                    {"name": "Source IP", "id": "src_ip"},
                    {"name": "Destination IP", "id": "dst_ip"},
                    {"name": "Dest Port", "id": "dst_port"},
                ],
                sort_action="native",
                page_size=15,
            )
        ])

# --- Callback for Live Traffic Table ---
@app.callback(
    Output('live-traffic-table', 'data'),
    Input('interval-component', 'n_intervals'),
    Input('tabs-main', 'value')
)
def update_traffic_table(n, tab):
    if tab != 'tab-traffic': return dash.no_update
    try:
        df = pd.read_csv(LOG_FILE)
        return df.tail(50).iloc[::-1].to_dict('records')
    except Exception: return []

# --- Callback for Device Table ---
@app.callback(
    Output('device-table', 'data'),
    Input('interval-component', 'n_intervals'),
    Input('tabs-main', 'value')
)
def update_device_table(n, tab):
    if tab != 'tab-devices': return dash.no_update
    try:
        conn = sqlite3.connect(DB_FILE)
        df = pd.read_sql_query("SELECT * FROM devices ORDER BY last_seen DESC", conn)
        conn.close()
        return df.to_dict('records')
    except Exception: return []

# --- NEW Callback for Alerts Table ---
@app.callback(
    Output('alerts-table', 'data'),
    Input('interval-component', 'n_intervals'),
    Input('tabs-main', 'value')
)
def update_alerts_table(n, tab):
    if tab != 'tab-alerts': return dash.no_update
    try:
        conn = sqlite3.connect(DB_FILE)
        # Get all alerts, newest first
        df = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC", conn)
        conn.close()
        return df.to_dict('records')
    except Exception as e:
        print(f"Error reading alerts DB: {e}")
        return []

# --- Main part of the script ---
if __name__ == '__main__':
    print("🚀 Starting dashboard v0.3...")
    print("View at http://127.0.0.1:8050")
    app.run(debug=True)