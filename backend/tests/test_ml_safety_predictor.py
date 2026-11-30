import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.ml.predictor import predict_ci_safety
from app.ml.trainer import get_latest_metrics, train_and_evaluate_models

@pytest.fixture
def client():
    return TestClient(app)

def test_predict_ci_safety_logic():
    # 1. Patch bump test
    patch_finding = {
        "file": "requirements.txt",
        "package": "requests",
        "tool": "osv",
        "original_block": "requests==2.31.0",
        "patched_block": "requests==2.31.1",
        "description": "Upgrade requests from 2.31.0 to 2.31.1"
    }
    res_patch = predict_ci_safety(patch_finding, "python")
    assert "ci_failure_risk" in res_patch
    assert "ci_pass_probability" in res_patch
    assert res_patch["risk_level"] == "LOW_RISK"
    assert res_patch["badge_color"] == "emerald"
    
    # 2. Major bump test
    major_finding = {
        "file": "requirements.txt",
        "package": "flask",
        "tool": "osv",
        "original_block": "flask==1.1.1",
        "patched_block": "flask==3.1.3",
        "description": "Upgrade flask from 1.1.1 to 3.1.3"
    }
    res_major = predict_ci_safety(major_finding, "python")
    assert res_major["ci_failure_risk"] > 0.5
    assert res_major["risk_level"] == "HIGH_RISK"
    assert res_major["badge_color"] == "red"
    assert any("Major Version Jump" in rf["factor"] for rf in res_major["risk_factors"])

def test_ml_metrics_structure():
    metrics = get_latest_metrics()
    assert metrics["status"] == "TRAINED"
    assert "production_model" in metrics
    assert "production_metrics" in metrics
    assert "roc_auc" in metrics["production_metrics"]
    assert metrics["production_metrics"]["roc_auc"] > 0.85
    assert "model_comparison" in metrics
    assert len(metrics["model_comparison"]) >= 3
    assert "top_feature_importances" in metrics

def test_ml_api_endpoints_authorized(client, monkeypatch):
    # Mock verify_token
    from app.auth import verify_token
    app.dependency_overrides[verify_token] = lambda: {"user_id": 1, "username": "testuser"}
    
    try:
        # GET metrics
        resp = client.get("/api/ml/metrics")
        assert resp.status_code == 200
        data = resp.json()
        assert data["production_model"] == "Random Forest"
        assert "roc_auc" in data["production_metrics"]
        
        # POST predict-safety
        predict_body = {
            "finding": {
                "file": "requirements.txt",
                "package": "urllib3",
                "tool": "osv",
                "original_block": "urllib3==1.26.4",
                "patched_block": "urllib3==1.26.5",
                "description": "Upgrade urllib3 from 1.26.4 to 1.26.5"
            },
            "repo_language": "python"
        }
        pred_resp = client.post("/api/ml/predict-safety", json=predict_body)
        assert pred_resp.status_code == 200
        pred_data = pred_resp.json()
        assert pred_data["risk_level"] == "LOW_RISK"
        assert pred_data["ci_pass_probability"] > 0.7
    finally:
        app.dependency_overrides.pop(verify_token, None)
