import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output
import dash_cytoscape as cyto
import pandas as pd
import sqlite3

LOG_FILE = "network_traffic.log"
DB_FILE = "sentinel.db"

# Load extra layouts for Cytoscape
cyto.load_extra_layouts()

app = dash.Dash(__name__, suppress_callback_exceptions=True)

app.layout = html.Div([
    html.H1("Home Network Monitor - v0.4"),
    
    dcc.Interval(
        id='interval-component',
        interval=5*1000,  # 5 seconds
        n_intervals=0
    ),
    
    dcc.Tabs(id="tabs-main", value='tab-map', children=[ # Default to the map
        dcc.Tab(label='Network Map', value='tab-map'), # NEW TAB
        dcc.Tab(label='Security Alerts', value='tab-alerts'),
        dcc.Tab(label='Discovered Devices', value='tab-devices'),
        dcc.Tab(label='Live Traffic', value='tab-traffic'),
    ]),
    
    html.Div(id='tabs-content')
])

# --- Stylesheet for Cytoscape ---
# This defines how our nodes and edges will look
cyto_stylesheet = [
    # Style for all nodes
    {
        'selector': 'node',
        'style': {
            'label': 'data(label)',
            'font-size': '12px',
            'color': '#EAEAEA',
            'text-valign': 'bottom',
            'text-halign': 'center',
            'text-margin-y': '5px',
            'background-color': '#00AFFF',
            'border-width': 1,
            'border-color': '#0077B5',
            'shape': 'ellipse',
            'width': '30px',
            'height': '30px',
        }
    },
    # Style for "Internal" device nodes
    {
        'selector': '[type = "internal"]',
        'style': {
            'background-color': '#00AFFF',
            'border-color': '#0077B5',
            'shape': 'ellipse',
            'width': '50px',
            'height': '50px',
            'font-weight': 'bold',
        }
    },
    # Style for "External" IP nodes
    {
        'selector': '[type = "external"]',
        'style': {
            'background-color': '#E0E0E0',
            'border-color': '#AAAAAA',
            'shape': 'rectangle',
        }
    },
    # Style for all edges
    {
        'selector': 'edge',
        'style': {
            'width': 2,
            'line-color': '#444',
            'target-arrow-shape': 'triangle',
            'target-arrow-color': '#444',
            'curve-style': 'bezier',
        }
    }
]

# --- Callback for Tabs ---
@app.callback(
    Output('tabs-content', 'children'),
    Input('tabs-main', 'value')
)
def render_tab_content(tab):
    if tab == 'tab-map':
        # --- NEW Network Map Tab ---
        return html.Div([
            html.H3('Live Device Communication Map'),
            cyto.Cytoscape(
                id='network-map',
                layout={'name': 'cose-bilkent'}, # 'cose-bilkent' is a good auto-layout
                style={'width': '100%', 'height': '700px'},
                stylesheet=cyto_stylesheet,
                elements=[] # Elements will be loaded by the callback
            )
        ])
    elif tab == 'tab-alerts':
        # (Same as before)
        return html.Div([
            html.H3('Security Alerts (Newest First)'),
            dash_table.DataTable(id='alerts-table',
                columns=[
                    {"name": "Timestamp", "id": "timestamp"},
                    {"name": "Severity", "id": "severity"},
                    {"name": "Description", "id": "description"},
                    {"name": "Source IP", "id": "src_ip"},
                    {"name": "Dest IP", "id": "dst_ip"},
                    {"name": "Dest Port", "id": "dst_port"},
                ],
                sort_action="native", page_size=20,
                style_data_conditional=[
                    {'if': {'filter_query': '{severity} = "CRITICAL"'}, 'backgroundColor': '#850000', 'color': 'white'},
                    {'if': {'filter_query': '{severity} = "Medium"'}, 'backgroundColor': '#a18800', 'color': 'white'}
                ]
            )
        ])
    elif tab == 'tab-devices':
        # (Same as before)
        return html.Div([
            html.H3('Discovered Network Devices'),
            dash_table.DataTable(id='device-table',
                columns=[
                    {"name": "MAC Address", "id": "mac"}, {"name": "Manufacturer", "id": "manufacturer"},
                    {"name": "First Seen", "id": "first_seen"}, {"name": "Last Seen", "id": "last_seen"},
                ],
                sort_action="native", page_size=15,
            )
        ])
    elif tab == 'tab-traffic':
        # (Same as before)
        return html.Div([
            html.H3('Real-time Network Traffic Log'),
            dash_table.DataTable(id='live-traffic-table',
                columns=[
                    {"name": "Timestamp", "id": "timestamp"}, {"name": "Protocol", "id": "protocol"},
                    {"name": "Source IP", "id": "src_ip"}, {"name": "Destination IP", "id": "dst_ip"},
                    {"name": "Dest Port", "id": "dst_port"},
                ],
                sort_action="native", page_size=15,
            )
        ])

# --- Callback for Live Traffic Table --- (Unchanged)
@app.callback(Output('live-traffic-table', 'data'),
              Input('interval-component', 'n_intervals'), Input('tabs-main', 'value'))
def update_traffic_table(n, tab):
    if tab != 'tab-traffic': return dash.no_update
    try:
        df = pd.read_csv(LOG_FILE)
        return df.tail(50).iloc[::-1].to_dict('records')
    except Exception: return []

# --- Callback for Device Table --- (Unchanged)
@app.callback(Output('device-table', 'data'),
              Input('interval-component', 'n_intervals'), Input('tabs-main', 'value'))
def update_device_table(n, tab):
    if tab != 'tab-devices': return dash.no_update
    try:
        conn = sqlite3.connect(DB_FILE)
        df = pd.read_sql_query("SELECT * FROM devices ORDER BY last_seen DESC", conn)
        conn.close()
        return df.to_dict('records')
    except Exception: return []

# --- Callback for Alerts Table --- (Unchanged)
@app.callback(Output('alerts-table', 'data'),
              Input('interval-component', 'n_intervals'), Input('tabs-main', 'value'))
def update_alerts_table(n, tab):
    if tab != 'tab-alerts': return dash.no_update
    try:
        conn = sqlite3.connect(DB_FILE)
        df = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC", conn)
        conn.close()
        return df.to_dict('records')
    except Exception as e: return []


# --- NEW Callback for Network Map ---
@app.callback(
    Output('network-map', 'elements'),
    Input('interval-component', 'n_intervals'),
    Input('tabs-main', 'value')
)
def update_network_map(n, tab):
    if tab != 'tab-map':
        return dash.no_update
        
    elements = []
    external_ips = set()
    
    try:
        conn = sqlite3.connect(DB_FILE)
        
        # 1. Add all internal devices as nodes
        devices_df = pd.read_sql_query("SELECT mac, manufacturer FROM devices", conn)
        for _, row in devices_df.iterrows():
            elements.append({
                'data': {
                    'id': row['mac'], 
                    'label': row['manufacturer'],
                    'type': 'internal'
                }
            })
        
        # 2. Get all connections from device_profiles
        profiles_df = pd.read_sql_query(
            "SELECT mac, dst_ip FROM device_profiles GROUP BY mac, dst_ip", conn
        )
        conn.close()
        
        for _, row in profiles_df.iterrows():
            # Add the external IP as a node (if not already added)
            if row['dst_ip'] not in external_ips:
                elements.append({
                    'data': {
                        'id': row['dst_ip'],
                        'label': row['dst_ip'],
                        'type': 'external'
                    }
                })
                external_ips.add(row['dst_ip'])
            
            # Add the edge connecting the device to the external IP
            elements.append({
                'data': {
                    'id': f"{row['mac']}-{row['dst_ip']}",
                    'source': row['mac'],
                    'target': row['dst_ip']
                }
            })
            
        return elements
        
    except Exception as e:
        print(f"Error reading DB for map: {e}")
        return []

# --- Main part of the script ---
if __name__ == '__main__':
    print("🚀 Starting dashboard v0.4...")
    print("View at http://127.0.0.1:8050")
    app.run(debug=True)