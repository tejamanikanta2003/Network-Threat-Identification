import scapy.all as scapy
from scapy.utils import PcapReader
from scapy.packet import Packet # Explicitly import the base Packet class for reliable type checking
from collections import defaultdict, Counter
import numpy as np
import pandas as pd
import os
from typing import Dict, Any, List, Tuple

# --- Configuration ---
# Set the benign file once
BENIGN_PCAP = "dataset/BenignTraffic.pcap.csv"

# List of anomaly files to compare against the benign file
ANOMALY_PCAPS = [
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset/BenignTraffic.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\BrowserHijacking.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\CommandInjection.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\DDoS-ACK_Fragmentation.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\DDoS-HTTP_Flood-.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset/DDoS-ICMP_Flood.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\DDoS-ICMP_Fragmentation.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\DDoS-PSHACK_Flood.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\DDoS-RSTFINFlood.pcap.csv",
    "C:\Users\HP\Desktop\Network_Analysis_Project\dataset\VulnerabilityScan.pcap.csv",
    # Add any other anomaly PCAP files here for automated comparison
]

MAX_PACKETS = 5000000 
TOP_N_VALUES = 5 

# Fields that are often numeric but should be treated as discrete/ID for counting unique occurrences, 
# rather than averaging (like ports, sequence numbers, flags).
DISCRETE_FIELDS_FOR_COUNTING = [
    'sport', 'dport', 'src', 'dst', 'flags', 'rcode', 'tos', 
    'id', 'seq', 'ack', 'frag', 'window', 'urgptr', 'hwdst', 'hwsrc',
    'op', 'ar_op' # ARP fields
]


def get_flow_tuple(pkt: scapy.packet.Packet) -> Tuple[Any, Any]:
    """
    Generates a canonical 5-tuple key for flow tracking (SrcIP, DstIP, SrcPort, DstPort, Protocol).
    The key is sorted to treat A->B and B->A as the same flow.
    """
    if 'IP' not in pkt:
        return None, None

    src_ip = pkt['IP'].src
    dst_ip = pkt['IP'].dst
    proto = pkt['IP'].proto # Protocol number (e.g., 6 for TCP, 17 for UDP)
    
    sport, dport = None, None

    # Determine transport layer ports
    if 'TCP' in pkt:
        sport = pkt['TCP'].sport
        dport = pkt['TCP'].dport
    elif 'UDP' in pkt:
        sport = pkt['UDP'].sport
        dport = pkt['UDP'].dport
    else:
        # Include other protocols like ICMP by using 0 for ports
        if proto == 1: # ICMP
            sport, dport = 0, 0
        else:
            return None, None 

    # Canonical flow key construction
    ip_pair = tuple(sorted((src_ip, dst_ip)))
    port_pair = tuple(sorted((sport, dport)))
    
    # Key: (IP_A, IP_B, Port_A, Port_B, Protocol)
    flow_key = (ip_pair[0], ip_pair[1], port_pair[0], port_pair[1], proto)
    return flow_key, proto


def extract_granular_features(pcap_path: str) -> Dict[str, Any]:
    """
    Parses a single PCAP and extracts statistics for per-packet fields, inter-packet, and flow metrics.
    Uses dynamic layer and field extraction.
    """
    if not os.path.exists(pcap_path):
        print(f"Error: File not found at {pcap_path}")
        return None

    field_distributions = defaultdict(lambda: defaultdict(list))
    active_flows = {}
    prev_time = None 
    all_iat_list = [] # For overall inter-packet time
    packet_count = 0

    try:
        reader = PcapReader(pcap_path)
        for pkt in reader:
            if packet_count >= MAX_PACKETS:
                break
                
            current_time = pkt.time

            # --- 1. Per-Packet Feature Extraction (Dynamic Layer Traversal) ---
            current_layer = pkt.getlayer(0)
            while current_layer:
                layer_name = current_layer.name
                
                # Iterate through all fields defined in this layer instance
                for field, value in current_layer.fields.items():
                    # Special handling for TCP flags: Convert object to string
                    if field == 'flags' and layer_name == 'TCP':
                        value = str(value) 
                    
                    # Skip complex byte/payload fields by checking against bytes, bytearray, and the base Packet class
                    if isinstance(value, (bytes, bytearray, Packet)):
                        continue
                        
                    # FIX: Convert unhashable types (like lists/dicts for options/records) to strings for discrete counting
                    if isinstance(value, (list, dict)):
                        value = str(value)
                    
                    # Use a combined key for uniqueness (Layer_Field)
                    field_distributions[layer_name][field].append(value)

                # Move to the next layer
                current_layer = current_layer.payload


            # --- 2. Inter-Packet Feature (Overall IAT) ---
            if prev_time is not None:
                iat = current_time - prev_time
                all_iat_list.append(iat)
            prev_time = current_time

            # --- 3. Flow-Based Feature Tracking ---
            flow_key, _ = get_flow_tuple(pkt)
            
            if flow_key:
                # Use total packet length for byte count
                flow_len = len(pkt)
                
                if flow_key not in active_flows:
                    # Initialize new flow
                    active_flows[flow_key] = {
                        'start_time': current_time,
                        'last_time': current_time,
                        'packet_count': 1,
                        'byte_count': flow_len,
                        'flow_iat_list': [],
                    }
                else:
                    # Update existing flow
                    flow = active_flows[flow_key]
                    
                    # IAT within the flow
                    flow_iat = current_time - flow['last_time']
                    flow['flow_iat_list'].append(flow_iat)
                    
                    flow['last_time'] = current_time
                    flow['packet_count'] += 1
                    flow['byte_count'] += flow_len

            packet_count += 1
            
    except Exception as e:
        print(f"An error occurred while reading {pcap_path}: {e}")
        return None

    # --- 4. Final Statistical Calculation ---
    stats_output = {}
    
    # A. Per-Packet Stats (Dynamic Logic)
    for layer, fields_data in field_distributions.items():
        stats_output[layer] = {}
        for field, values in fields_data.items():
            if not values: continue

            # Determine if the field should be treated as Discrete/ID or Continuous
            is_discrete_field = field in DISCRETE_FIELDS_FOR_COUNTING
            
            # Continuous Fields (Distribution Stats)
            if not is_discrete_field:
                try:
                    # Filter for only numeric values to calculate stats
                    vals_array = np.array([v for v in values if isinstance(v, (int, float))])
                    if len(vals_array) > 1:
                        stats_output[layer][field] = {
                            'Type': 'Continuous', 'Count': len(vals_array), 'Mean': np.mean(vals_array),
                            'Std Dev': np.std(vals_array), 'Min': np.min(vals_array), 'Max': np.max(vals_array),
                        }
                        continue # Move to next field if successful
                except Exception:
                    # If conversion or stats fail, fall through to discrete/mixed handling
                    pass

            # Discrete Fields (Top Occurrences) or fallback if Continuous failed
            # This is where the original TypeError was happening, now fixed by converting lists/dicts to strings earlier.
            counter = Counter(values)
            top_values = counter.most_common(TOP_N_VALUES)
            stats_output[layer][field] = {'Type': 'Discrete/ID', 'Top Values': top_values}
    
    # B. Flow Metrics and Overall IAT
    flow_metrics_data = defaultdict(list)
    
    for flow_key, flow in active_flows.items():
        # Only aggregate stats for flows with more than one packet to calculate duration/IAT
        if flow['packet_count'] > 1:
            duration = flow['last_time'] - flow['start_time']
            flow_metrics_data['Flow_Duration'].append(duration)
            flow_metrics_data['Flow_Packet_Count'].append(flow['packet_count'])
            flow_metrics_data['Flow_Byte_Count'].append(flow['byte_count'])
            
            if flow['flow_iat_list']:
                flow_iat_array = np.array(flow['flow_iat_list'])
                flow_metrics_data['Flow_IAT_Mean'].append(np.mean(flow_iat_array))
                flow_metrics_data['Flow_IAT_StdDev'].append(np.std(flow_iat_array))

    # Add overall IAT stats (Inter-Packet)
    if all_iat_list:
        iat_array = np.array(all_iat_list)
        flow_metrics_data['Overall_IAT_Mean'].append(np.mean(iat_array))
        flow_metrics_data['Overall_IAT_StdDev'].append(np.std(iat_array))

    stats_output['Flow_Metrics'] = {}
    for metric, values in flow_metrics_data.items():
        if len(values) > 1:
            vals_array = np.array(values)
            stats_output['Flow_Metrics'][metric] = {
                'Type': 'Continuous',
                'Count': len(vals_array),
                'Mean': np.mean(vals_array),
                'Std Dev': np.std(vals_array),
                'Min': np.min(vals_array),
                'Max': np.max(vals_array),
            }
        
    return stats_output

def compare_field_statistics(stats1: Dict, stats2: Dict, name1: str, name2: str):
    """
    Compares the calculated field statistics layer by layer for two datasets.
    """
    print("=" * 70)
    print(f"GRANULAR FIELD COMPARISON: {name1} (Benign) vs {name2} (Anomaly)")
    print("=" * 70)

    all_layers = set(stats1.keys()) | set(stats2.keys())

    for layer in sorted(list(all_layers)):
        
        # Highlight Flow Metrics explicitly
        if layer == 'Flow_Metrics':
            print(f"\n## {layer} (Temporal & Flow Aggregation) ⏱")
        else:
            print(f"\n## {layer} Layer Comparison 🔬")
        
        fields1 = set(stats1.get(layer, {}).keys())
        fields2 = set(stats2.get(layer, {}).keys())
        all_fields = sorted(list(fields1 | fields2))

        for field in all_fields:
            data1 = stats1.get(layer, {}).get(field)
            data2 = stats2.get(layer, {}).get(field)

            if not data1 and not data2:
                continue

            print(f"\n--- Field: *{field}* ---")
            
            # Continuous Fields Comparison 
            if data1 and data1.get('Type') == 'Continuous' and data2 and data2.get('Type') == 'Continuous':
                
                mean1 = data1.get('Mean', 0)
                mean2 = data2.get('Mean', 0)
                std1 = data1.get('Std Dev', 0)
                std2 = data2.get('Std Dev', 0)

                # Flag for significant difference
                is_diff = abs(mean1 - mean2) > max(std1, std2) * 1.0 
                diff_emoji = "⚠ Significant Difference" if is_diff else "✅ Similar Distribution"
                
                print(f"Type: *{data1['Type']}* ({diff_emoji})")
                
                comp_data = {
                    'Metric': ['Mean', 'Std Dev', 'Min', 'Max', 'Count'],
                    name1: [data1['Mean'], data1['Std Dev'], data1['Min'], data1['Max'], data1['Count']],
                    name2: [data2['Mean'], data2['Std Dev'], data2['Min'], data2['Max'], data2['Count']],
                }
                # Format floats to 4 decimal places
                comp_df = pd.DataFrame(comp_data).set_index('Metric').map(lambda x: f"{x:.4f}" if isinstance(x, (float, np.float64)) else x)
                print(comp_df.to_markdown(numalign="left", stralign="left"))
                print(f"*Contrast:* A large difference in *Mean* or a smaller *Std Dev* in one file suggests a highly uniform or focused traffic pattern (e.g., all packets having the same {field} value).")

            # Discrete Fields Comparison (Ports, Flags, Addresses, IDs)
            elif data1 and data1.get('Type', '').startswith('Discrete') and data2 and data2.get('Type', '').startswith('Discrete'):
                
                print(f"Type: *{data1['Type']}*")
                
                # Normalize counts for better comparison
                total1 = sum(count for _, count in data1['Top Values'])
                total2 = sum(count for _, count in data2['Top Values'])
                
                # Combine all top values for a unified view
                all_values = set(val for val, _ in data1['Top Values']) | set(val for val, _ in data2['Top Values'])
                
                disc_data = []
                for val in all_values:
                    count1 = next((c for v, c in data1['Top Values'] if v == val), 0)
                    count2 = next((c for v, c in data2['Top Values'] if v == val), 0)
                    
                    percent1 = (count1 / total1 * 100) if total1 else 0
                    percent2 = (count2 / total2 * 100) if total2 else 0

                    disc_data.append({
                        'Value': val, 
                        f'{name1} %': f"{percent1:.2f}% ({count1})", 
                        f'{name2} %': f"{percent2:.2f}% ({count2})"
                    })
                
                disc_df = pd.DataFrame(disc_data)
                print(disc_df.to_markdown(numalign="left", stralign="left"))
                
                print(f"*Contrast:* Check the percentage breakdown. Major differences indicate that the dominant *{field}* values in one file are rare or absent in the other.")

            # Missing or Mixed Data
            else:
                missing = ""
                if not data1: missing += name1
                if not data2: missing += (", " if missing else "") + name2
                print(f"Data not tracked or insufficient data for both files: {missing}")

    print("\n" + "=" * 70)
    print("END OF GRANULAR FIELD COMPARISON")
    print("=" * 70)
    
if __name__ == "_main_":
    # 1. Extract Benign Stats once
    print(f"Starting extraction for the Benign file: {BENIGN_PCAP}")
    benign_stats = extract_granular_features(BENIGN_PCAP)
    benign_name = os.path.basename(BENIGN_PCAP)
    print(f"Benign extraction complete. Processed {MAX_PACKETS} packets (max).")

    if not benign_stats:
        print("Cannot proceed with comparisons: Benign file failed to process.")
    else:
        # 2. Loop through all anomaly files and compare
        for i, anomaly_pcap in enumerate(ANOMALY_PCAPS):
            print(f"\n{'#'*20} Starting Anomaly Comparison {i+1}/{len(ANOMALY_PCAPS)} {'#'*20}")
            
            anomaly_name = os.path.basename(anomaly_pcap)
            print(f"Extracting features for Anomaly file: {anomaly_pcap}")
            
            anomaly_stats = extract_granular_features(anomaly_pcap)
            
            if anomaly_stats:
                compare_field_statistics(benign_stats, anomaly_stats, benign_name, anomaly_name)
            else:
                print(f"Skipping comparison for {anomaly_name} due to extraction failure.")

        print("\nAll comparisons finished.")
