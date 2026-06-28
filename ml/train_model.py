import pandas as pd
import numpy as np
import os
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, classification_report
import data_processor

def train():
    dataset_path = 'cicids2017_sample.csv'
    
    # Generate data if it doesn't exist
    if not os.path.exists(dataset_path):
        data_processor.generate_mock_cicids2017_data(dataset_path, num_samples=10000)
        
    print("Loading dataset...")
    df = pd.read_csv(dataset_path)
    
    X = df.drop('Label', axis=1)
    y = df['Label']
    
    print("Splitting data...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("Scaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Initialize base models
    print("Initializing models (RF, SVM, KNN)...")
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    # probability=True is required for soft voting in SVM
    svm = SVC(kernel='rbf', probability=True, random_state=42)
    knn = KNeighborsClassifier(n_neighbors=5)
    
    # Create Ensemble Voting Classifier
    # 'soft' voting predicts the class label based on the argmax of the sums of the predicted probabilities
    ensemble = VotingClassifier(
        estimators=[('rf', rf), ('svm', svm), ('knn', knn)],
        voting='soft',
        weights=[2, 1, 1] # Giving slightly more weight to RF as it usually performs best on network data
    )
    
    print("Training Ensemble Model... This may take a moment.")
    ensemble.fit(X_train_scaled, y_train)
    
    print("Evaluating Model...")
    y_pred = ensemble.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nEnsemble Accuracy: {acc * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['BENIGN', 'DDoS']))
    
    # Save model and scaler
    print("Saving model and scaler to disk...")
    joblib.dump(ensemble, 'model.pkl')
    joblib.dump(scaler, 'scaler.pkl')
    print("Training complete. Artifacts saved as model.pkl and scaler.pkl.")

if __name__ == "__main__":
    train()
