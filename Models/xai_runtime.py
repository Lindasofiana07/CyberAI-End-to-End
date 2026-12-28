import numpy as np
import pandas as pd
from time import perf_counter

class RuntimeSHAP:

    def __init__(self, model, metadata):
        self.imputer = model.named_steps['imputer']
        self.classifier = model.named_steps['classifier']
        self.features = metadata['features']
        self.explainer = None

    def explain(self, features, prediction, probability):

        start = perf_counter()

        if self.explainer is None:
            import shap
            self.explainer = shap.TreeExplainer(
                self.classifier
            )

        X = pd.DataFrame(
            [features],
            columns=self.features,
            dtype=float
        )

        X_transformed = np.asarray(
            self.imputer.transform(X)
        )

        names = self.imputer.get_feature_names_out(
            self.features
        )

        shap_values = self.explainer.shap_values(
            X_transformed
        )

        class_idx = list(
            self.classifier.classes_
        ).index(prediction)

        if isinstance(shap_values, list):
            values = shap_values[class_idx][0]
        else:
            values = shap_values[0, :, class_idx]

        base = float(
            self.explainer.expected_value[class_idx]
        )

        reconstructed = base + float(np.sum(values))

        if not np.isclose(reconstructed, probability,
                          atol=1e-5):
            raise ValueError("SHAP probability mismatch")

        top_indices = np.argsort(
            np.abs(values)
        )[::-1][:5]

        top_features = []

        for j in top_indices:
            top_features.append({
                'feature': str(names[j]),
                'value': float(X_transformed[0, j]),
                'shap_value': float(values[j])
            })

        return {
            'status': 'success',
            'method': 'TreeSHAP',
            'explained_class': prediction,
            'base_probability': base,
            'predicted_probability': float(probability),
            'top_features': top_features,
            'explanation_ms': (
                perf_counter() - start
            ) * 1000
        }
