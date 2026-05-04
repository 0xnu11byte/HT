import networkx as nx
import re

def build_graph(file_path):

    G = nx.DiGraph()

    with open(file_path, 'r') as f:
        code = f.read()

    # Extract assignments
    assigns = re.findall(r'assign\s+(\w+)\s*=\s*(.*);', code)

    for left, right in assigns:
        signals = re.findall(r'\b\w+\b', right)

        for sig in signals:
            G.add_edge(sig, left)

    return G


def extract_graph_features(file_path):

    G = build_graph(file_path)

    features = {
        "num_nodes": G.number_of_nodes(),
        "num_edges": G.number_of_edges(),
        "avg_degree": 0,
        "max_degree": 0
    }

    if G.number_of_nodes() > 0:
        degrees = [d for n, d in G.degree()]
        features["avg_degree"] = sum(degrees) / len(degrees)
        features["max_degree"] = max(degrees)

    return features