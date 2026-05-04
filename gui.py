import sys
import re
import joblib
import pandas as pd
import tempfile
import os

from ast_features import extract_ast_features
from graph_features import extract_graph_features

from PyQt5.QtWidgets import (
    QApplication, QWidget, QTextEdit, QPushButton,
    QLabel, QVBoxLayout, QHBoxLayout, QFrame
)

from PyQt5.QtGui import QColor, QTextCharFormat, QSyntaxHighlighter
from PyQt5.QtCore import Qt

# Load model
model = joblib.load("models/xgboost_ht_detector.pkl")
scaler = joblib.load("models/scaler.pkl")
feature_names = joblib.load("models/feature_names.pkl")


# ---------------------------------------
# Syntax Highlighter (Verilog + Suspicious)
# ---------------------------------------
class VerilogHighlighter(QSyntaxHighlighter):

    def __init__(self, document):
        super().__init__(document)

        self.rules = []

        # ---------------------------------------
        # 1. VERILOG KEYWORDS
        # ---------------------------------------
        keywords = [
            "module", "endmodule", "input", "output", "wire", "reg",
            "always", "if", "else", "case", "endcase", "assign",
            "begin", "end"
        ]

        fmt = QTextCharFormat()
        fmt.setForeground(QColor("#4FC3F7"))  # cyan

        for word in keywords:
            self.rules.append((rf"\b{word}\b", fmt))

        # ---------------------------------------
        # 2. DATA TYPES / NUMBERS
        # ---------------------------------------
        num_fmt = QTextCharFormat()
        num_fmt.setForeground(QColor("#A5D6A7"))  # light green

        self.rules.append((r"\b\d+\b", num_fmt))
        self.rules.append((r"\b\d+'[bhd][0-9a-fA-F]+\b", num_fmt))

        # ---------------------------------------
        # 3. OPERATORS
        # ---------------------------------------
        op_fmt = QTextCharFormat()
        op_fmt.setForeground(QColor("#FFD54F"))  # yellow

        self.rules.append((r"==|!=|<=|>=|&&|\|\||\+|-|\*|/|\^|&|\|", op_fmt))

        # ---------------------------------------
        # 4. COMMENTS
        # ---------------------------------------
        comment_fmt = QTextCharFormat()
        comment_fmt.setForeground(QColor("#757575"))  # grey
        comment_fmt.setFontItalic(True)

        self.rules.append((r"//.*", comment_fmt))

        # ---------------------------------------
        # 5. TROJAN KEYWORDS (HIGH RISK)
        # ---------------------------------------
        trojan_fmt = QTextCharFormat()
        trojan_fmt.setForeground(QColor("#FF5252"))  # red
        trojan_fmt.setFontWeight(75)

        trojan_words = ["trojan", "trigger"]
        for word in trojan_words:
            self.rules.append((rf"\b{word}\b", trojan_fmt))

        # ---------------------------------------
        # 6. STEALTH / SUSPICIOUS LOGIC
        # ---------------------------------------
        stealth_fmt = QTextCharFormat()
        stealth_fmt.setForeground(QColor("#FF9800"))  # orange

        self.rules.append((r"==", stealth_fmt))
        self.rules.append((r"&&|\|\|", stealth_fmt))

        # ---------------------------------------
        # 7. HARD-CODED CONSTANT TRIGGERS
        # ---------------------------------------
        const_fmt = QTextCharFormat()
        const_fmt.setForeground(QColor("#BA68C8"))  # purple
        const_fmt.setFontWeight(75)

        self.rules.append((r"4'b1111|8'hFF", const_fmt))

        # ---------------------------------------
        # 8. LFSR / COUNTER (MEDIUM RISK)
        # ---------------------------------------
        lfsr_fmt = QTextCharFormat()
        lfsr_fmt.setForeground(QColor("#F06292"))  # pink

        self.rules.append((r"\blfsr\b", lfsr_fmt))
        self.rules.append((r"\bcounter\b", lfsr_fmt))

    # ---------------------------------------
    # APPLY FORMATTING
    # ---------------------------------------
    def highlightBlock(self, text):
        for pattern, fmt in self.rules:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                start, end = match.span()
                self.setFormat(start, end - start, fmt)



# ---------------------------------------
# Feature Extraction (Simplified for GUI)
# ---------------------------------------

def extract_features(code):

    # ---------------------------------------
    # SAVE TEMP FILE (for AST/Graph)
    # ---------------------------------------
    with tempfile.NamedTemporaryFile(delete=False, suffix=".v", mode='w') as tmp:
        tmp.write(code)
        temp_path = tmp.name

    # ---------------------------------------
    # BASIC FEATURES
    # ---------------------------------------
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

    # ---------------------------------------
    # TROJAN FEATURES
    # ---------------------------------------
    suspicious_lfsr = len(re.findall(r'lfsr', code, re.I))
    suspicious_trigger = len(re.findall(r'trigger', code, re.I))
    suspicious_trojan = len(re.findall(r'trojan', code, re.I))
    suspicious_counter = len(re.findall(r'counter', code, re.I))

    # ---------------------------------------
    # STEALTH FEATURES
    # ---------------------------------------
    num_comparisons = len(re.findall(r'==', code))
    num_constants = len(re.findall(r"\b\d+'b[01]+\b", code))
    suspicious_constants = len(re.findall(r"4'b1111|8'hFF", code))
    suspicious_logic_chain = len(re.findall(r'&&|\|\|', code))

    # ---------------------------------------
    # COMPLEXITY
    # ---------------------------------------
    num_begin = len(re.findall(r'\bbegin\b', code))
    num_end = len(re.findall(r'\bend\b', code))
    num_nonblocking = len(re.findall(r'<=', code))
    num_blocking = len(re.findall(r'=', code))

    file_lines = len(code.splitlines())

    # ---------------------------------------
    # AST + GRAPH
    # ---------------------------------------
    try:
        ast_f = extract_ast_features(temp_path)
    except Exception as e:
        print(f"[AST ERROR] {e}")
        ast_f = {}

    try:
        graph_f = extract_graph_features(temp_path)
    except Exception as e:
        print(f"[GRAPH ERROR] {e}")
        graph_f = {}

    # ---------------------------------------
    # NORMALIZATION
    # ---------------------------------------
    trojan_density = (
        suspicious_lfsr +
        suspicious_trigger +
        suspicious_trojan +
        suspicious_counter
    ) / max(file_lines, 1)

    comparison_ratio = num_comparisons / max(file_lines, 1)
    logic_chain_ratio = suspicious_logic_chain / max(file_lines, 1)

    # ---------------------------------------
    # FINAL FEATURES
    # ---------------------------------------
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

    # cleanup temp file
    try:
        os.remove(temp_path)
    except:
        pass

    return features


# ---------------------------------------
# Main GUI
# ---------------------------------------
class Dashboard(QWidget):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("Hardware Trojan Detection Dashboard")
        self.setGeometry(100, 100, 1100, 600)

        self.setStyleSheet("""
            QWidget {
                background-color: #121212;
                color: white;
                font-family: Arial;
            }
            QTextEdit {
                background-color: #1E1E1E;
                color: white;
                border: 1px solid #333;
            }
            QPushButton {
                background-color: #03A9F4;
                padding: 8px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #0288D1;
            }
        """)

        main_layout = QHBoxLayout()

        # ---------------------------------------
        # LEFT: CODE EDITOR
        # ---------------------------------------
        self.editor = QTextEdit()
        self.editor.setPlaceholderText("Paste Verilog code here...")
        VerilogHighlighter(self.editor.document())

        # ---------------------------------------
        # RIGHT: DASHBOARD
        # ---------------------------------------
        right_panel = QVBoxLayout()

        self.result = QLabel("Result: -")
        self.result.setStyleSheet("font-size: 18px;")

        self.prob = QLabel("Probability: -")

        self.features_box = QTextEdit()
        self.features_box.setReadOnly(True)

        self.analyze_btn = QPushButton("Analyze Code")
        self.analyze_btn.clicked.connect(self.analyze)

        right_panel.addWidget(self.result)
        right_panel.addWidget(self.prob)
        right_panel.addWidget(self.analyze_btn)
        right_panel.addWidget(QLabel("Extracted Features:"))
        right_panel.addWidget(self.features_box)

        main_layout.addWidget(self.editor, 2)
        main_layout.addLayout(right_panel, 1)

        self.setLayout(main_layout)


    def highlight_line(self, line_number, color):

        block = self.editor.document().findBlockByLineNumber(line_number)

        cursor = self.editor.textCursor()
        cursor.setPosition(block.position())

        fmt = QTextCharFormat()
        fmt.setBackground(color)

        cursor.select(cursor.LineUnderCursor)
        cursor.setCharFormat(fmt)

    def highlight_suspicious_lines(self, code):

        cursor = self.editor.textCursor()
        fmt_clear = QTextCharFormat()
        fmt_clear.setBackground(QColor("#1E1E1E"))

        # Clear old formatting
        cursor.select(cursor.Document)
        cursor.setCharFormat(fmt_clear)

        lines = code.split("\n")

        for i, line in enumerate(lines):

            color = None

            # 🚨 HIGH RISK
            if re.search(r'trojan|trigger', line, re.I):
                color = QColor(255, 80, 80)   # RED

            # ⚠ MEDIUM
            elif re.search(r'==|&&|\|\|', line):
                color = QColor(255, 165, 0)   # ORANGE

            # 🧠 STEALTH
            elif re.search(r"4'b1111|8'hFF", line):
                color = QColor(180, 120, 255) # PURPLE

            # 🔁 LFSR / COUNTER
            elif re.search(r'lfsr|counter', line, re.I):
                color = QColor(255, 105, 180) # PINK

            if color:
                self.highlight_line(i, color)

    # ---------------------------------------
    # ANALYSIS FUNCTION
    # ---------------------------------------
    def analyze(self):

        # Reset UI
        self.result.setText("Analyzing...")
        self.prob.setText("")
        self.features_box.clear()
        QApplication.processEvents()

        code = self.editor.toPlainText()

        if not code.strip():
            self.result.setText("⚠ Enter code")
            return

        try:
            features = extract_features(code)
            X = pd.DataFrame([features])

            # 🔥 FIX: Use saved feature names
            missing_cols = []

            for col in feature_names:
                if col not in X.columns:
                    X[col] = 0
                    missing_cols.append(col)

            # Remove extra columns
            X = X[feature_names]

            # Scale
            X_scaled = scaler.transform(X)

            # Predict
            prob = model.predict_proba(X_scaled)[0][1]

            self.highlight_suspicious_lines(code)

            # Risk Levels
            if prob > 0.75:
                text = "⚠ HIGH-RISK TROJAN"
                color = "red"
            elif prob > 0.4:
                text = "⚠ SUSPICIOUS"
                color = "orange"
            else:
                text = "✓ SAFE"
                color = "lightgreen"

            self.result.setText(f"Result: {text}")
            self.result.setStyleSheet(f"color: {color}; font-size: 20px;")

            self.prob.setText(f"Trojan Probability: {prob*100:.2f}%")

            # Debug info
            debug_info = f"Missing Features Filled: {len(missing_cols)}\n\n{features}"
            self.features_box.setText(debug_info)

        except Exception as e:
            self.result.setText("❌ Error")
            self.features_box.setText(str(e))


# ---------------------------------------
# RUN APP
# ---------------------------------------
if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = Dashboard()
    window.show()
    sys.exit(app.exec_())