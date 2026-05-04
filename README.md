# 🛡️ Hardware Trojan Detection Using Machine Learning

## 📌 Overview
Hardware Trojans are malicious modifications inserted into integrated circuits during design or fabrication. These hidden changes can cause security breaches, data leakage, or system malfunction.

This project presents a **Machine Learning-based approach** to detect Hardware Trojans in **Verilog RTL designs** using extracted structural and behavioral features. The system uses an **XGBoost classifier** and provides a **GUI interface** for real-time analysis.

---

## 🎯 Objectives
- Detect Hardware Trojans in Verilog HDL code
- Extract meaningful structural and behavioral features
- Build a robust ML model for classification
- Provide a user-friendly GUI for analysis

---

## 🧠 Key Features
- 🔍 Automated feature extraction from Verilog code
- 📊 Structural, behavioral, and Trojan-specific analysis
- ⚡ XGBoost-based classification model
- 🖥️ Interactive GUI using PyQt5
- 📈 Visualization of results (accuracy, ROC, confusion matrix)

---

## 🏗️ System Workflow
1. Input Verilog HDL code/file
2. Parse and extract features
3. Normalize feature set
4. Apply trained XGBoost model
5. Predict: Trojan / Clean
6. Display results in GUI

---

## 📊 Features Extracted

### Structural Features
- Number of modules
- Inputs / Outputs
- Wires and registers
- Assign statements

### Behavioral Features
- Always blocks
- If-else conditions
- Case statements

### Operator Features
- AND, OR, XOR, NOT operations

### Trojan-Specific Features
- Rare trigger conditions
- Hidden logic patterns
- FSM anomalies

---

## 🤖 Machine Learning Model
- **Algorithm:** XGBoost (Extreme Gradient Boosting)
- **Reason for selection:**
  - High accuracy on tabular data
  - Handles imbalanced datasets
  - Efficient training and prediction

---

## 📁 Dataset
- Source: Science Data Bank
- Paper: Z. Fan, “ht.zip”, 2024  
- URL: https://cstr.cn/31253.11.sciencedb.18459.00D92261  
- Classes:
  - Trojan-Free (TjFree)
  - Trojan-Inserted (TjIn)

---

## 🧪 Results
- Accuracy: ~87%
- Good precision and recall for both classes
- Strong ROC curve performance
- Effective feature importance distribution

---

## 🖥️ GUI Features
- Paste or load Verilog code
- Detect Hardware Trojan instantly
- Display prediction result
- Highlight suspicious patterns
- Show confidence score

---

## 🛠️ Tech Stack
- Python 🐍
- Scikit-learn
- XGBoost
- Pandas, NumPy
- PyQt5 (GUI)
- Matplotlib (visualization)

---

## 📂 Project Structure
project/
│
├── dataset/
├── models/
├── feature_extraction.py
├── train_model.py
├── gui.py
├── prediction.py
├── utils.py
└── README.md


---

## 🚀 How to Run

### 1. Clone Repository
```bash
git clone https://github.com/your-username/hardware-trojan-detection.git
cd hardware-trojan-detection
```

### 2. Install Dependencies
```
pip install -r requirements.txt
```

### 3. Run GUI
```
python gui.py
```
### 📈 Future Improvements
- Deep Learning (Graph Neural Networks)
- Real-time detection in EDA tools
- Larger and more diverse datasets
- FPGA-level validation 


📜 License
- This project is for academic purposes only.
