import random
import pandas as pd
import numpy as np

def generate_ci_patch_dataset(num_samples: int = 1500, random_seed: int = 42) -> pd.DataFrame:
    """
    Generates a realistic software engineering dataset for predicting CI failure / build breaks
    from automated security patches, dependency bumps, workflow fixes, and code modifications.
    """
    rng = np.random.RandomState(random_seed)
    random.seed(random_seed)
    
    records = []
    
    for _ in range(num_samples):
        fix_type = random.choice([
            'dependency_bump', 
            'dependency_bump', 
            'actionlint_syntax_fix', 
            'docker_hardening', 
            'sast_code_patch'
        ])
        
        repo_lang = random.choice(['python', 'javascript', 'dockerfile', 'yaml'])
        has_tests = 1 if rng.rand() > 0.25 else 0
        
        if fix_type == 'dependency_bump':
            touches_manifest = 1
            touches_wf = 0
            files_count = 1 if rng.rand() > 0.15 else 2
            # 0=patch (e.g. 1.1.1->1.1.2), 1=minor (e.g. 1.1->1.2), 2=major (e.g. 1.1->3.1)
            v_jump = int(rng.choice([0, 1, 2], p=[0.50, 0.35, 0.15]))
            lines_add = int(rng.choice([1, 2, 3]))
            lines_del = int(rng.choice([1, 2]))
            lang_mismatch = 0
            
            # Latent risk score
            # Major bumps often break APIs; minor bumps have low-moderate risk; patch bumps are safe
            jump_weight = 3.2 if v_jump == 2 else (0.7 if v_jump == 1 else -1.2)
            risk_latent = (
                -1.8
                + jump_weight
                + 0.5 * has_tests * (1.0 if v_jump == 2 else 0.0)
                + 0.1 * (lines_add + lines_del)
                + rng.normal(0, 0.35)
            )
                
        elif fix_type == 'actionlint_syntax_fix':
            touches_manifest = 0
            touches_wf = 1
            files_count = 1
            v_jump = 0
            lines_add = int(rng.randint(2, 45))
            lines_del = int(rng.randint(1, 35))
            # Mismatched toolchains (e.g. python repo with npm test command)
            lang_mismatch = 1 if (repo_lang == 'python' and rng.rand() > 0.85) else 0
            
            risk_latent = (
                -2.3
                + 3.5 * lang_mismatch
                + 0.04 * (lines_add + lines_del)
                + rng.normal(0, 0.35)
            )
                
        elif fix_type == 'docker_hardening':
            touches_manifest = 0
            touches_wf = 0
            files_count = 1
            v_jump = 0
            lines_add = int(rng.randint(1, 6))
            lines_del = int(rng.randint(1, 4))
            lang_mismatch = 0
            risk_latent = -2.6 + 0.08 * (lines_add + lines_del) + rng.normal(0, 0.3)
            
        else:  # sast_code_patch
            touches_manifest = 0
            touches_wf = 0
            files_count = int(rng.choice([1, 2, 3], p=[0.75, 0.2, 0.05]))
            v_jump = 0
            lines_add = int(rng.randint(1, 25))
            lines_del = int(rng.randint(1, 15))
            lang_mismatch = 0
            total_churn = lines_add + lines_del
            risk_latent = (
                -2.2
                + 0.05 * total_churn
                + (0.8 if total_churn > 25 else 0.0)
                + rng.normal(0, 0.35)
            )

        total_churn = lines_add + lines_del
        # Logistic sigmoid probability
        prob = 1.0 / (1.0 + np.exp(-risk_latent))
        ci_failed = 1 if prob > 0.50 else 0
        
        records.append({
            "lines_added": lines_add,
            "lines_deleted": lines_del,
            "total_churn": total_churn,
            "files_modified_count": files_count,
            "touches_workflow": touches_wf,
            "touches_manifest": touches_manifest,
            "fix_type": fix_type,
            "version_jump_type": v_jump,
            "has_test_suite": has_tests,
            "repo_language": repo_lang,
            "language_mismatch": lang_mismatch,
            "ci_failed": ci_failed
        })
        
    return pd.DataFrame(records)
