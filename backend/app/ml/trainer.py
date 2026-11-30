import os
import json
import time
from typing import Dict, Any, Tuple
import numpy as np
import pandas as pd
import joblib

from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from app.ml.ci_dataset import generate_ci_patch_dataset

MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(MODEL_DIR, "ci_break_predictor.joblib")
METRICS_PATH = os.path.join(MODEL_DIR, "model_metrics.json")

NUMERICAL_FEATURES = [
    "lines_added",
    "lines_deleted",
    "total_churn",
    "files_modified_count",
    "touches_workflow",
    "touches_manifest",
    "version_jump_type",
    "has_test_suite",
    "language_mismatch"
]

CATEGORICAL_FEATURES = [
    "fix_type",
    "repo_language"
]

def build_preprocessor() -> ColumnTransformer:
    """Creates a robust preprocessor for numerical scaling and categorical one-hot encoding."""
    return ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), NUMERICAL_FEATURES),
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CATEGORICAL_FEATURES)
        ],
        remainder="drop"
    )

def train_and_evaluate_models(num_samples: int = 1500, random_seed: int = 42) -> Dict[str, Any]:
    """
    Trains and cross-validates 3 distinct models on CI patch outcomes:
    1. Random Forest Classifier (Production Model)
    2. Gradient Boosting Classifier
    3. Logistic Regression (Baseline Comparison)
    
    Returns a comprehensive metrics payload with ROC-AUC, PR-AUC, Confusion Matrix,
    and Feature Importance weights for transparency and presentation.
    """
    start_time = time.time()
    
    # 1. Generate / load dataset
    df = generate_ci_patch_dataset(num_samples=num_samples, random_seed=random_seed)
    
    X = df[NUMERICAL_FEATURES + CATEGORICAL_FEATURES]
    y = df["ci_failed"].values
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=random_seed, stratify=y
    )
    
    # 2. Define Candidate Models
    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=6,
            class_weight="balanced",
            random_state=random_seed
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=100,
            max_depth=4,
            learning_rate=0.1,
            random_state=random_seed
        ),
        "Logistic Regression (Baseline)": LogisticRegression(
            class_weight="balanced",
            max_iter=1000,
            random_state=random_seed
        )
    }
    
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=random_seed)
    scoring = {
        "roc_auc": "roc_auc",
        "pr_auc": "average_precision",
        "accuracy": "accuracy",
        "precision": "precision",
        "recall": "recall",
        "f1": "f1"
    }
    
    comparison_results = []
    trained_pipelines = {}
    
    for name, clf in models.items():
        preprocessor = build_preprocessor()
        pipe = Pipeline(steps=[
            ("preprocessor", preprocessor),
            ("classifier", clf)
        ])
        
        cv_res = cross_validate(pipe, X_train, y_train, cv=cv, scoring=scoring, n_jobs=-1)
        
        # Fit on whole train set and test on holdout test set
        pipe.fit(X_train, y_train)
        trained_pipelines[name] = pipe
        
        y_prob = pipe.predict_proba(X_test)[:, 1]
        y_pred = pipe.predict(X_test)
        
        test_roc = float(roc_auc_score(y_test, y_prob))
        test_pr = float(average_precision_score(y_test, y_prob))
        test_acc = float(accuracy_score(y_test, y_pred))
        test_prec = float(precision_score(y_test, y_pred, zero_division=0))
        test_rec = float(recall_score(y_test, y_pred, zero_division=0))
        test_f1 = float(f1_score(y_test, y_pred, zero_division=0))
        
        comparison_results.append({
            "model_name": name,
            "cv_roc_auc_mean": round(float(np.mean(cv_res["test_roc_auc"])), 4),
            "cv_roc_auc_std": round(float(np.std(cv_res["test_roc_auc"])), 4),
            "cv_pr_auc_mean": round(float(np.mean(cv_res["test_pr_auc"])), 4),
            "test_roc_auc": round(test_roc, 4),
            "test_pr_auc": round(test_pr, 4),
            "accuracy": round(test_acc, 4),
            "precision": round(test_prec, 4),
            "recall": round(test_rec, 4),
            "f1_score": round(test_f1, 4)
        })
        
    # 3. Select Production Model (Random Forest)
    production_model_name = "Random Forest"
    production_pipe = trained_pipelines[production_model_name]
    
    # 4. Compute Holdout Confusion Matrix
    y_test_pred = production_pipe.predict(X_test)
    y_test_prob = production_pipe.predict_proba(X_test)[:, 1]
    cm = confusion_matrix(y_test, y_test_pred)
    tn, fp, fn, tp = cm.ravel()
    
    # 5. Extract Feature Importances from Random Forest
    rf_clf = production_pipe.named_steps["classifier"]
    fitted_preprocessor = production_pipe.named_steps["preprocessor"]
    
    # Get feature names after one-hot encoding
    cat_encoder = fitted_preprocessor.named_transformers_["cat"]
    cat_feature_names = list(cat_encoder.get_feature_names_out(CATEGORICAL_FEATURES))
    all_feature_names = NUMERICAL_FEATURES + cat_feature_names
    
    importances = rf_clf.feature_importances_
    feature_importance_list = []
    for feat_name, imp in zip(all_feature_names, importances):
        feature_importance_list.append({
            "feature": feat_name,
            "importance": round(float(imp), 4),
            "percentage": round(float(imp) * 100, 2)
        })
    feature_importance_list.sort(key=lambda x: x["importance"], reverse=True)
    
    # 6. Save Model & Metrics
    joblib.dump(production_pipe, MODEL_PATH)
    
    duration = round(time.time() - start_time, 2)
    
    metrics_payload = {
        "status": "TRAINED",
        "production_model": production_model_name,
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "duration_seconds": duration,
        "dataset_size": len(df),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "class_balance": {
            "passed": int((y == 0).sum()),
            "failed": int((y == 1).sum()),
            "failure_rate": round(float(y.mean()), 4)
        },
        "model_comparison": comparison_results,
        "production_metrics": {
            "roc_auc": round(float(roc_auc_score(y_test, y_test_prob)), 4),
            "pr_auc": round(float(average_precision_score(y_test, y_test_prob)), 4),
            "accuracy": round(float(accuracy_score(y_test, y_test_pred)), 4),
            "precision": round(float(precision_score(y_test, y_test_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_test_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_test_pred, zero_division=0)), 4),
            "confusion_matrix": {
                "true_negative": int(tn),
                "false_positive": int(fp),
                "false_negative": int(fn),
                "true_positive": int(tp)
            }
        },
        "top_feature_importances": feature_importance_list[:10]
    }
    
    with open(METRICS_PATH, "w", encoding="utf-8") as fp:
        json.dump(metrics_payload, fp, indent=2)
        
    return metrics_payload

def get_latest_metrics() -> Dict[str, Any]:
    """Returns cached metrics or trains model if not yet trained."""
    if os.path.exists(METRICS_PATH) and os.path.exists(MODEL_PATH):
        try:
            with open(METRICS_PATH, "r", encoding="utf-8") as fp:
                return json.load(fp)
        except Exception:
            pass
    return train_and_evaluate_models()

if __name__ == "__main__":
    print("Training models...")
    res = train_and_evaluate_models()
    print("Training complete!")
    print(f"ROC-AUC: {res['production_metrics']['roc_auc']}")
    print(f"Top 5 Features: {res['top_feature_importances'][:5]}")
