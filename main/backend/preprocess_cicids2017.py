import pandas as pd
import numpy as np
import os
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')

class CICIDS2017Preprocessor:
    """Preprocess CICIDS2017 dataset for training"""
    
    # Standard column mapping from CICIDS2017 to our format
    COLUMN_MAPPING = {
        # Source/Destination info
        'Source IP': 'src_ip',
        'Destination IP': 'dst_ip',
        'Source Port': 'src_port',
        'Destination Port': 'dst_port',
        
        # Flow features
        'Flow Duration': 'duration',
        'Total Fwd Packets': 'packet_count',
        'Total Length of Fwd Packets': 'byte_count',
        'Fwd Packet Length Max': 'max_packet_size',
        'Fwd Packet Length Min': 'min_packet_size',
        'Fwd Packet Length Mean': 'avg_packet_size',
        
        # Flags
        'FIN Flag Count': 'fin_flag_count',
        'SYN Flag Count': 'syn_flag_count',
        'RST Flag Count': 'rst_flag_count',
        'PSH Flag Count': 'psh_flag_count',
        'ACK Flag Count': 'ack_flag_count',
        'URG Flag Count': 'urg_flag_count',
        
        # Protocol
        'Protocol': 'protocol',
        
        # Label
        'Label': 'attack_type'
    }
    
    # Attack type categories
    ATTACK_CATEGORIES = {
        'BENIGN': 'BENIGN',
        
        # DDoS variants
        'DDoS': 'DDoS',
        'DoS Hulk': 'DDoS',
        'DoS GoldenEye': 'DDoS',
        'DoS slowloris': 'DDoS',
        'DoS Slowhttptest': 'DDoS',
        'Heartbleed': 'DDoS',
        
        # Scanning
        'PortScan': 'PortScan',
        
        # Brute Force
        'FTP-Patator': 'BruteForce',
        'SSH-Patator': 'BruteForce',
        
        # Web Attacks
        'Web Attack - Brute Force': 'WebAttack',
        'Web Attack - XSS': 'WebAttack',
        'Web Attack - Sql Injection': 'WebAttack',
        
        # Botnet
        'Bot': 'Botnet',
        
        # Infiltration
        'Infiltration': 'Infiltration'
    }
    
    def __init__(self, data_dir='datasets/CICIDS2017'):
        self.data_dir = Path(data_dir)
        self.processed_df = None
        

    
    def list_available_files(self):
        """List available CSV files in data directory"""
        if not self.data_dir.exists():
            print(f"Directory not found: {self.data_dir}")
            self.download_instructions()
            return []
        
        csv_files = list(self.data_dir.glob("*.csv"))
        
        if not csv_files:
            print(f"No CSV files found in: {self.data_dir}")
            return []
        
        print(f"\n[OK] Found {len(csv_files)} CSV files:")
        for i, file in enumerate(csv_files, 1):
            size_mb = file.stat().st_size / (1024*1024)
            print(f"  {i}. {file.name} ({size_mb:.1f} MB)")
        
        return csv_files
    
    def load_single_file(self, file_path):
        """Load and preprocess a single CSV file"""
        print(f"\nLoading: {file_path.name}")
        
        try:
            # Read CSV with error handling
            df = pd.read_csv(file_path, encoding='utf-8', low_memory=False)
            print(f"[OK] Loaded {len(df):,} rows")
            
            # Strip whitespace from column names
            df.columns = df.columns.str.strip()
            
            # Handle infinity and NaN values
            df.replace([np.inf, -np.inf], np.nan, inplace=True)
            
            return df
            
        except Exception as e:
            print(f"Error loading file: {e}")
            return None
    
    def standardize_columns(self, df):
        """Standardize column names"""
        # Rename columns
        for old_name, new_name in self.COLUMN_MAPPING.items():
            if old_name in df.columns:
                df = df.rename(columns={old_name: new_name})
        
        return df
    
    def clean_data(self, df):
        """Clean and handle missing values"""
        print("Cleaning data...")
        
        original_rows = len(df)
        
        # Remove rows with missing critical columns
        critical_cols = ['src_ip', 'dst_ip', 'src_port', 'dst_port']
        for col in critical_cols:
            if col in df.columns:
                df = df.dropna(subset=[col])
        
        # Fill numeric columns with median
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        for col in numeric_cols:
            if df[col].isna().any():
                df[col].fillna(df[col].median(), inplace=True)
        
        # Fill remaining NaN with 0
        df.fillna(0, inplace=True)
        
        # Remove duplicates
        df = df.drop_duplicates()
        
        rows_removed = original_rows - len(df)
        print(f"   [OK] Removed {rows_removed:,} invalid rows")
        
        return df
    
    def categorize_attacks(self, df):
        """Categorize attack types into main categories"""
        if 'attack_type' not in df.columns:
            return df
        
        # Strip whitespace and map to categories
        df['attack_type'] = df['attack_type'].str.strip()
        df['attack_category'] = df['attack_type'].map(
            lambda x: self.ATTACK_CATEGORIES.get(x, 'Unknown')
        )
        
        # Create binary label
        df['label'] = (df['attack_type'] != 'BENIGN').astype(int)
        
        # Print distribution
        print("\n Attack Distribution:")
        attack_dist = df['attack_category'].value_counts()
        for attack, count in attack_dist.items():
            pct = (count / len(df)) * 100
            print(f"      {attack:<15} {count:>8,} ({pct:>5.1f}%)")
        
        return df
    
    def add_derived_features(self, df):
        """Add derived features"""
        print("Engineering features...")
        
        # Add timestamp if not exists
        if 'timestamp' not in df.columns:
            df['timestamp'] = pd.Timestamp.now().isoformat()
        
        # Calculate flag count
        flag_cols = [col for col in df.columns if 'flag_count' in col.lower()]
        if flag_cols:
            df['flag_count'] = df[flag_cols].sum(axis=1)
        else:
            df['flag_count'] = 0
        
        # Ensure duration is positive
        if 'duration' in df.columns:
            df['duration'] = df['duration'].abs()
            df['duration'] = df['duration'].replace(0, 0.001)
        
        # Ensure packet count is positive
        if 'packet_count' in df.columns:
            df['packet_count'] = df['packet_count'].abs()
            df['packet_count'] = df['packet_count'].replace(0, 1)
        
        # Ensure byte count is positive
        if 'byte_count' in df.columns:
            df['byte_count'] = df['byte_count'].abs()
        
        return df
    
    def balance_dataset(self, df, max_samples_per_class=50000):
        """Balance the dataset to prevent class imbalance"""
        print(f"\n Balancing dataset (max {max_samples_per_class:,} per class)...")
        
        if 'attack_category' not in df.columns:
            return df
        
        balanced_dfs = []
        for category in df['attack_category'].unique():
            category_df = df[df['attack_category'] == category]
            
            if len(category_df) > max_samples_per_class:
                category_df = category_df.sample(n=max_samples_per_class, random_state=42)
            
            balanced_dfs.append(category_df)
        
        df_balanced = pd.concat(balanced_dfs, ignore_index=True)
        df_balanced = df_balanced.sample(frac=1, random_state=42).reset_index(drop=True)
        
        print(f"   [OK] Balanced: {len(df):,} -> {len(df_balanced):,} rows")
        
        return df_balanced
    
    def process_all_files(self, balance=True, max_samples_per_class=50000):
        """Process all CSV files in the directory"""
        csv_files = self.list_available_files()
        
        if not csv_files:
            return None
        
        all_dataframes = []
        
        for csv_file in csv_files:
            df = self.load_single_file(csv_file)
            
            if df is not None:
                df = self.standardize_columns(df)
                df = self.clean_data(df)
                df = self.categorize_attacks(df)
                df = self.add_derived_features(df)
                all_dataframes.append(df)
        
        if not all_dataframes:
            print("\nNo data processed successfully")
            return None
        
        # Combine all dataframes
        print("\nCombining all files...")
        combined_df = pd.concat(all_dataframes, ignore_index=True)
        print(f"[OK] Combined dataset: {len(combined_df):,} rows")
        
        # Balance if requested
        if balance:
            combined_df = self.balance_dataset(combined_df, max_samples_per_class)
        
        self.processed_df = combined_df
        return combined_df
    
    def save_processed_data(self, output_file='processed_cicids2017.csv'):
        """Save processed dataset"""
        if self.processed_df is None:
            print("No processed data to save")
            return
        
        self.processed_df.to_csv(output_file, index=False)
        print(f"\n[OK] Saved processed dataset to: {output_file}")
        print(f"  Rows: {len(self.processed_df):,}")
        print(f"  Columns: {len(self.processed_df.columns)}")
        print(f"  Size: {os.path.getsize(output_file) / (1024*1024):.1f} MB")
    
    def get_statistics(self):
        """Get dataset statistics"""
        if self.processed_df is None:
            return None
        
        df = self.processed_df
        
        stats = {
            'total_samples': len(df),
            'benign_samples': len(df[df['label'] == 0]),
            'malicious_samples': len(df[df['label'] == 1]),
            'attack_types': df['attack_category'].value_counts().to_dict(),
            'features': list(df.columns),
            'missing_values': df.isna().sum().sum(),
            'memory_usage_mb': df.memory_usage(deep=True).sum() / (1024*1024)
        }
        
        return stats


def main():
    """Main preprocessing pipeline"""
    print("="*70)
    print("CICIDS2017 DATASET PREPROCESSING")
    print("="*70)
    
    # Initialize preprocessor
    preprocessor = CICIDS2017Preprocessor(data_dir='datasets/CICIDS2017')
    
    # Check if dataset exists
    if not Path('datasets/CICIDS2017').exists():
        
        # Create directory structure
        print("\nCreating directory structure...")
        Path('datasets/CICIDS2017').mkdir(parents=True, exist_ok=True)
        print("[OK] Created: ./datasets/CICIDS2017/")
        print("\nPlease download the dataset and run this script again.")
        return
    
    # Process all files
    print("\n[1/3] Processing CICIDS2017 files...")
    df = preprocessor.process_all_files(balance=True, max_samples_per_class=50000)
    
    if df is None:
        print("\nProcessing failed. Check dataset files.")
        return
    
    # Save processed data
    print("\n[2/3] Saving processed dataset...")
    preprocessor.save_processed_data('processed_cicids2017.csv')
    
    # Print statistics
    print("\n[3/3] Dataset Statistics:")
    print("="*70)
    stats = preprocessor.get_statistics()
    
    print(f"Total Samples:      {stats['total_samples']:,}")
    print(f"Benign:             {stats['benign_samples']:,} ({stats['benign_samples']/stats['total_samples']*100:.1f}%)")
    print(f"Malicious:          {stats['malicious_samples']:,} ({stats['malicious_samples']/stats['total_samples']*100:.1f}%)")
    print(f"\nAttack Categories:")
    for attack, count in stats['attack_types'].items():
        print(f"  {attack:<15} {count:>8,}")
    print(f"\nTotal Features:     {len(stats['features'])}")
    print(f"Missing Values:     {stats['missing_values']}")
    print(f"Memory Usage:       {stats['memory_usage_mb']:.1f} MB")
    print("="*70)
    
    print("\n[OK] Preprocessing complete!")
    print("\nNext steps:")
    print("  1. Use 'processed_cicids2017.csv' for training")
    print("  2. Run: python train_model.py")


if __name__ == "__main__":
    main()