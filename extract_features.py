import os
import re
import logging
import pandas as pd

from ast_features import extract_ast_features
from graph_features import extract_graph_features

dataset = []

ROOT_DIR = r"C:\\Users\\gaurav\\Downloads\\ht\\dataset"
# ROOT_DIR = r"C:\\Users\\gaurav\\Downloads\\ht\\src_updated\\dataset"

# Create logs folder
os.makedirs("logs", exist_ok=True)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.FileHandler("logs/extraction.log"),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger()

def extract_features(file_path):

    with open(file_path, 'r', errors='ignore') as f:
        code = f.read()

    # -----------------------------
    # BASIC FEATURES (Regex)
    # -----------------------------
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

    # -----------------------------
    # TROJAN / SUSPICIOUS FEATURES
    # -----------------------------
    suspicious_lfsr = len(re.findall(r'lfsr', code, re.IGNORECASE))
    suspicious_trigger = len(re.findall(r'trigger', code, re.IGNORECASE))
    suspicious_trojan = len(re.findall(r'trojan', code, re.IGNORECASE))
    suspicious_counter = len(re.findall(r'counter', code, re.IGNORECASE))

    # 🔥 NEW: Stealth Trojan Detection
    num_comparisons = len(re.findall(r'==', code))
    num_constants = len(re.findall(r"\b\d+'b[01]+\b", code))
    suspicious_constants = len(re.findall(r"4'b1111|8'hFF", code))
    suspicious_logic_chain = len(re.findall(r'&&|\|\|', code))

    # -----------------------------
    # COMPLEXITY
    # -----------------------------
    num_begin = len(re.findall(r'\bbegin\b', code))
    num_end = len(re.findall(r'\bend\b', code))
    num_nonblocking = len(re.findall(r'<=', code))
    num_blocking = len(re.findall(r'=', code))

    file_lines = len(code.splitlines())

    # -----------------------------
    # AST FEATURES
    # -----------------------------
    # AST FEATURES
    try:
        if file_lines < 5000:
            ast_features = extract_ast_features(file_path)
        else:
            ast_features = {}
    except:
        ast_features = {}

    # -----------------------------
    # GRAPH FEATURES
    # -----------------------------
    try:
        graph_features = extract_graph_features(file_path)
    except:
        graph_features = {}

    # -----------------------------
    # DERIVED FEATURES (VERY IMPORTANT)
    # -----------------------------
    trojan_density = (
        suspicious_lfsr +
        suspicious_trigger +
        suspicious_trojan +
        suspicious_counter
    ) / max(file_lines, 1)

    logic_density = (num_assign + num_always) / max(file_lines, 1)
    control_density = (num_if + num_case) / max(file_lines, 1)

    # 🔥 NEW NORMALIZED FEATURES
    comparison_ratio = num_comparisons / max(file_lines, 1)
    constant_ratio = num_constants / max(file_lines, 1)
    logic_chain_ratio = suspicious_logic_chain / max(file_lines, 1)

    # -----------------------------
    # MERGE ALL FEATURES
    # -----------------------------
    features = {

        # Basic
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

        # Trojan Indicators
        "suspicious_lfsr": suspicious_lfsr,
        "suspicious_trigger": suspicious_trigger,
        "suspicious_trojan": suspicious_trojan,
        "suspicious_counter": suspicious_counter,

        # 🔥 Stealth Detection
        "num_comparisons": num_comparisons,
        "num_constants": num_constants,
        "suspicious_constants": suspicious_constants,
        "suspicious_logic_chain": suspicious_logic_chain,

        # Complexity
        "num_begin": num_begin,
        "num_end": num_end,
        "num_nonblocking": num_nonblocking,
        "num_blocking": num_blocking,

        # Stats
        "file_lines": file_lines,

        # Derived
        "trojan_density": trojan_density,
        "logic_density": logic_density,
        "control_density": control_density,

        "comparison_ratio": comparison_ratio,
        "constant_ratio": constant_ratio,
        "logic_chain_ratio": logic_chain_ratio
    }

    # Add AST + Graph
    features.update(ast_features)
    features.update(graph_features)

    return features


# -----------------------------------------
# DATASET CREATION
# -----------------------------------------

SKIP_FILES = ["table.v"]
MAX_LINES = 5000

for root, dirs, files in os.walk(ROOT_DIR):

    logger.info(f"Scanning directory: {root}")

    for file in files:

        if not file.endswith(".v"):
            continue

        if file.lower() in SKIP_FILES:
            logger.warning(f"Skipped (blacklist): {file}")
            continue

        path = os.path.join(root, file)

        try:
            with open(path, 'r', errors='ignore') as f:
                code = f.read()
        except Exception as e:
            logger.error(f"Error reading {file}: {e}")
            continue

        file_lines = len(code.splitlines())

        if file_lines > MAX_LINES:
            logger.warning(f"Skipped (large file): {file} [{file_lines} lines]")
            continue

        logger.info(f"Processing: {file}")

        try:
            features = extract_features(path)
        except Exception as e:
            logger.error(f"Feature extraction failed: {file} | {e}")
            continue

        label = 1 if "TjIn" in path else 0

        features["label"] = label
        features["file"] = file

        dataset.append(features)

# -----------------------------------------
# SAVE DATASET
# -----------------------------------------
df = pd.DataFrame(dataset)

os.makedirs("generated", exist_ok=True)

output_path = "generated/trojan_dataset.csv"

df.to_csv(output_path, index=False)

logger.info("Dataset generation complete")
logger.info(f"Total samples: {len(dataset)}")
logger.info(f"Saved to: {output_path}")

print("\nDataset Generated Successfully!")
print(f"Saved to: {output_path}")
print("Shape:", df.shape)
print(df.head())