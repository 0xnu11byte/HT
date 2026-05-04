import os
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
    roc_curve
)
from sklearn.preprocessing import StandardScaler

from xgboost import XGBClassifier
from imblearn.over_sampling import SMOTE

# ---------------------------------------
# Setup
# ---------------------------------------
os.makedirs("models", exist_ok=True)
os.makedirs("outputs", exist_ok=True)

# ---------------------------------------
# Load Dataset
# ---------------------------------------
df = pd.read_csv("generated/trojan_dataset.csv")
df.fillna(0, inplace=True)

print("\nDataset Loaded Successfully!")

# ---------------------------------------
# Prepare Data
# ---------------------------------------
X = df.drop(columns=["label", "file"])
y = df["label"]

# 🔥 SAVE FEATURE NAMES (IMPORTANT)
feature_names = list(X.columns)
joblib.dump(feature_names, "models/feature_names.pkl")

# ---------------------------------------
# Train-Test Split
# ---------------------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("\nOriginal Distribution:")
print(y_train.value_counts())

# ---------------------------------------
# Scaling
# ---------------------------------------
scaler = StandardScaler()

X_train = scaler.fit_transform(X_train)
X_test = scaler.transform(X_test)

joblib.dump(scaler, "models/scaler.pkl")

# ---------------------------------------
# SMOTE
# ---------------------------------------
smote = SMOTE(random_state=42)
X_train, y_train = smote.fit_resample(X_train, y_train)

print("\nAfter SMOTE:")
print(pd.Series(y_train).value_counts())

# ---------------------------------------
# Model
# ---------------------------------------
model = XGBClassifier(
    n_estimators=500,
    max_depth=6,
    learning_rate=0.03,
    subsample=0.9,
    colsample_bytree=0.9,
    scale_pos_weight=1.5,
    eval_metric='logloss',
    random_state=42
)

print("\nTraining Model...\n")

model.fit(X_train, y_train, verbose=False)

print("Training Complete!")

# ---------------------------------------
# Prediction
# ---------------------------------------
y_probs = model.predict_proba(X_test)[:, 1]

# 🔥 Custom threshold
threshold = 0.4
y_pred = (y_probs > threshold).astype(int)

# ---------------------------------------
# Evaluation
# ---------------------------------------
accuracy = accuracy_score(y_test, y_pred)
roc_auc = roc_auc_score(y_test, y_probs)

print(f"\nAccuracy: {accuracy * 100:.2f}%")
print(f"ROC-AUC: {roc_auc:.2f}")
print(f"Threshold Used: {threshold}")

print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))

cm = confusion_matrix(y_test, y_pred)
print("\nConfusion Matrix:\n", cm)

# ---------------------------------------
# Save Model
# ---------------------------------------
joblib.dump(model, "models/xgboost_ht_detector.pkl")

print("\nModel Saved!")

# ---------------------------------------
# Feature Importance Plot
# ---------------------------------------
plt.figure(figsize=(12, 6))
plt.bar(feature_names, model.feature_importances_)
plt.xticks(rotation=90)
plt.title("Feature Importance")
plt.tight_layout()
plt.savefig("outputs/feature_importance.png")
plt.close()

# ---------------------------------------
# ROC Curve
# ---------------------------------------
fpr, tpr, _ = roc_curve(y_test, y_probs)

plt.figure()
plt.plot(fpr, tpr, label=f"AUC = {roc_auc:.2f}")
plt.plot([0, 1], [0, 1], linestyle='--')
plt.legend()
plt.title("ROC Curve")
plt.savefig("outputs/roc_curve.png")
plt.close()

# ---------------------------------------
# Confusion Matrix Plot
# ---------------------------------------
plt.figure()
plt.imshow(cm)
for i in range(len(cm)):
    for j in range(len(cm[0])):
        plt.text(j, i, cm[i][j], ha='center', va='center')
plt.title("Confusion Matrix")
plt.savefig("outputs/confusion_matrix.png")
plt.close()

# ---------------------------------------
# Done
# ---------------------------------------
print("\n-----------------------------------")
print("Hardware Trojan Detection Complete")
print("-----------------------------------")

print("\nGenerated Files:")
print("- models/xgboost_ht_detector.pkl")
print("- models/scaler.pkl")
print("- models/feature_names.pkl   🔥 IMPORTANT")
print("- outputs/*.png")