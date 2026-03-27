# Step 1: Import Libraries
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler

# Step 2: Load the Dataset
df = pd.read_csv('dataset_full.csv')
print("Initial shape:", df.shape)
df.head()

# Step 3: Check for Missing Values
print("\nMissing values per column:")
print(df.isnull().sum())

# Optional: Drop rows with missing values or fill them
df = df.dropna()  # OR: df.fillna(method='ffill', inplace=True)

# Step 4: Convert Object/Category Columns to Numeric
label_encoders = {}
for col in df.select_dtypes(include=['object']).columns:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col])
    label_encoders[col] = le  # Save encoder if needed for future use

# Step 5: Split Features and Target
# Adjust target column name based on your data
target_column = 'Result' if 'Result' in df.columns else df.columns[-1]
X = df.drop(columns=[target_column])
y = df[target_column]

# Step 6: Optional – Feature Scaling
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# Step 7: Confirm Result
print("Processed feature matrix shape:", X_scaled.shape)
print("Target vector shape:", y.shape)