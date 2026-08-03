import csv

def cleanup_jisc_domains(input_filepath, output_filepath):
    """
    Cleans up the Jisc Domains CSV file.
    
    Transforms the multi-line domain format into:
    Owner Organisation Name, "domain1.com,domain2.com,domain3.com"
    """
    try:
        # 'utf-8-sig' automatically handles potential Byte Order Marks (BOM) in CSVs
        with open(input_filepath, mode='r', encoding='utf-8-sig') as infile, \
             open(output_filepath, mode='w', encoding='utf-8', newline='') as outfile:
            
            reader = csv.DictReader(infile)
            
            # Validation: check for the required source columns
            required_cols = ['Owner Organisation Name', 'Domains']
            for col in required_cols:
                if col not in reader.fieldnames:
                    raise ValueError(f"Missing required column in CSV: '{col}'")
            
            # QUOTE_MINIMAL automatically wraps fields in double-quotes only if they contain commas
            writer = csv.writer(outfile, quoting=csv.QUOTE_MINIMAL)
            
            # Write the header row
            writer.writerow(['Owner Organisation Name', 'Domains'])
            
            for row in reader:
                org_name = row['Owner Organisation Name'].strip() if row['Owner Organisation Name'] else ""
                raw_domains = row['Domains']
                
                if raw_domains:
                    # split() separates by any whitespace (including newlines and carriage returns)
                    domain_list = [d.strip() for d in raw_domains.split() if d.strip()]
                    cleaned_domains = ",".join(domain_list)
                else:
                    cleaned_domains = ""
                
                # Write the organization and the consolidated comma-separated domains list
                writer.writerow([org_name, cleaned_domains])
                
        print(f"🎉 Success! Cleaned file saved as: '{output_filepath}'")
        
    except FileNotFoundError:
        print(f"❌ Error: The file '{input_filepath}' could not be found.")
    except Exception as e:
        print(f"❌ An error occurred: {e}")

if __name__ == "__main__":
    # Change these filenames to match your local setup
    input_file = "jiscDomains.txt"
    output_file = "Jisc_DomainsSubnets_cleaned.csv"
    
    cleanup_jisc_domains(input_file, output_file)

