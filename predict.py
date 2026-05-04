import re
import joblib
import pandas as pd

from ast_features import extract_ast_features
from graph_features import extract_graph_features

# ---------------------------------------
# LOAD MODEL COMPONENTS
# ---------------------------------------
model = joblib.load("models/xgboost_ht_detector.pkl")
scaler = joblib.load("models/scaler.pkl")
feature_names = joblib.load("models/feature_names.pkl")

print("\nHardware Trojan Detection System")
print("--------------------------------")


# ---------------------------------------
# FEATURE EXTRACTION
# ---------------------------------------
def extract_features(file_path):

    with open(file_path, 'r', errors='ignore') as f:
        code = f.read()

    # BASIC
    num_modules = len(re.findall(r'\bmodule\b', code))
    num_inputs = len(re.findall(r'\binput\b', code))
    num_outputs = len(re.findall(r'\boutput\b', code))
    num_wires = len(re.findall(r'\bwire\b', code))
    num_regs = len(re.findall(r'\breg\b', code))
    num_assign = len(re.findall(r'\bassign\b', code))

    num_always = len(re.findall(r'\balways\b', code))
    num_if = len(re.findall(r'\bif\b', code))
    num_case = len(re.findall(r'\bcase\b', code))

    num_xor = len(re.findall(r'\^', code))
    num_and = len(re.findall(r'&', code))
    num_or = len(re.findall(r'\|', code))
    num_not = len(re.findall(r'~', code))
    num_shift = len(re.findall(r'<<|>>', code))

    # TROJAN
    suspicious_lfsr = len(re.findall(r'lfsr', code, re.I))
    suspicious_trigger = len(re.findall(r'trigger', code, re.I))
    suspicious_trojan = len(re.findall(r'trojan', code, re.I))
    suspicious_counter = len(re.findall(r'counter', code, re.I))

    # STEALTH
    num_comparisons = len(re.findall(r'==', code))
    num_constants = len(re.findall(r"\b\d+'b[01]+\b", code))
    suspicious_constants = len(re.findall(r"4'b1111|8'hFF", code))
    suspicious_logic_chain = len(re.findall(r'&&|\|\|', code))

    # COMPLEXITY
    num_begin = len(re.findall(r'\bbegin\b', code))
    num_end = len(re.findall(r'\bend\b', code))
    num_nonblocking = len(re.findall(r'<=', code))
    num_blocking = len(re.findall(r'=', code))

    file_lines = len(code.splitlines())

    # AST + GRAPH
    try:
        ast_f = extract_ast_features(file_path)
    except Exception as e:
        print(f"[AST ERROR] {e}")
        ast_f = {}

    try:
        graph_f = extract_graph_features(file_path)
    except Exception as e:
        print(f"[GRAPH ERROR] {e}")
        graph_f = {}

    # NORMALIZATION
    trojan_density = (
        suspicious_lfsr +
        suspicious_trigger +
        suspicious_trojan +
        suspicious_counter
    ) / max(file_lines, 1)

    comparison_ratio = num_comparisons / max(file_lines, 1)
    logic_chain_ratio = suspicious_logic_chain / max(file_lines, 1)

    features = {
        "num_modules": num_modules,
        "num_inputs": num_inputs,
        "num_outputs": num_outputs,
        "num_wires": num_wires,
        "num_regs": num_regs,
        "num_assign": num_assign,

        "num_always": num_always,
        "num_if": num_if,
        "num_case": num_case,

        "num_xor": num_xor,
        "num_and": num_and,
        "num_or": num_or,
        "num_not": num_not,
        "num_shift": num_shift,

        "suspicious_lfsr": suspicious_lfsr,
        "suspicious_trigger": suspicious_trigger,
        "suspicious_trojan": suspicious_trojan,
        "suspicious_counter": suspicious_counter,

        "num_comparisons": num_comparisons,
        "num_constants": num_constants,
        "suspicious_constants": suspicious_constants,
        "suspicious_logic_chain": suspicious_logic_chain,

        "num_begin": num_begin,
        "num_end": num_end,
        "num_nonblocking": num_nonblocking,
        "num_blocking": num_blocking,

        "file_lines": file_lines,
        "trojan_density": trojan_density,
        "comparison_ratio": comparison_ratio,
        "logic_chain_ratio": logic_chain_ratio
    }

    features.update(ast_f)
    features.update(graph_f)

    return features


# ---------------------------------------
# INPUT
# ---------------------------------------
file_path = input("\nEnter Verilog File Path: ")

features = extract_features(file_path)

X = pd.DataFrame([features])

# ---------------------------------------
# 🔥 SAFE FEATURE ALIGNMENT
# ---------------------------------------
missing_cols = []

for col in feature_names:
    if col not in X.columns:
        X[col] = 0
        missing_cols.append(col)

# Remove extra columns (VERY IMPORTANT)
X = X[feature_names]

print(f"\n[INFO] Missing features filled: {len(missing_cols)}")

# ---------------------------------------
# SCALE
# ---------------------------------------
X_scaled = scaler.transform(X)

# ---------------------------------------
# PREDICT
# ---------------------------------------
prob = model.predict_proba(X_scaled)[0][1]

# ---------------------------------------
# DECISION
# ---------------------------------------
if prob > 0.75:
    result = "⚠ HIGH-RISK TROJAN"
elif prob > 0.40:
    result = "⚠ SUSPICIOUS CIRCUIT"
else:
    result = "✓ SAFE CIRCUIT"

# ---------------------------------------
# OUTPUT
# ---------------------------------------
print("\nPrediction Result")
print("------------------")
print(result)

print(f"\nTrojan Probability: {prob * 100:.2f}%")

print("\n[DEBUG] Top Features:")
print(X.T.head(20))