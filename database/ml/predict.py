import joblib
import numpy as np
import os

# Global variables to cache the loaded model and scaler
_model = None
_scaler = None

def load_models():
    global _model, _scaler
    base_dir = os.path.dirname(os.path.abspath(__file__))
    model_path = os.path.join(base_dir, 'model.pkl')
    scaler_path = os.path.join(base_dir, 'scaler.pkl')
    
    if os.path.exists(model_path) and os.path.exists(scaler_path):
        _model = joblib.load(model_path)
        _scaler = joblib.load(scaler_path)
    else:
        raise FileNotFoundError(f"Model or scaler not found. Please run train_model.py first. Paths checked: {model_path}, {scaler_path}")

def predict_traffic(features):
    """
    Expects a list or numpy array of 8 features:
    [Flow Duration, Total Fwd Packets, Total Backward Packets, Fwd Packet Length Max, 
     Bwd Packet Length Min, Flow Bytes/s, Flow Packets/s, Packet Length Mean]
     
    Returns: 1 if DDoS, 0 if BENIGN
    """
    global _model, _scaler
    if _model is None or _scaler is None:
        load_models()
        
    features_array = np.array(features).reshape(1, -1)
    scaled_features = _scaler.transform(features_array)
    prediction = _model.predict(scaled_features)
    
    return int(prediction[0])

if __name__ == "__main__":
    # Test with dummy data
    try:
        # Dummy benign traffic features
        benign_sample = [2000, 3, 2, 150, 50, 1500, 25, 100]
        print(f"Benign Sample Prediction: {predict_traffic(benign_sample)} (Expected 0)")
        
        # Dummy DDoS traffic features
        ddos_sample = [500000, 200, 1, 1400, 0, 500000, 10000, 1200]
        print(f"DDoS Sample Prediction: {predict_traffic(ddos_sample)} (Expected 1)")
    except Exception as e:
        print(f"Error during testing: {e}")
