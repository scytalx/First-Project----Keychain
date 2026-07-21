use std::env;
use rand::rngs::OsRng;
use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer, VerifyingKey, Verifier};
use std::fs;


enum Command {
        Generate(String),
        List,
        Sign(String, String),
        Verify(String, String, String),
    }

fn main() {
    let args: Vec<String> = env::args().collect();


    let action = &args[1];
    let action_lowercase = action.to_lowercase();


    // verification of the written action and storage in enum
    let ordre= match action_lowercase.as_str() {
        "generate" => {
            let key_name_for_generate= &args[2];
            Command::Generate(key_name_for_generate.clone())
        },

        "list" => Command::List,

        "sign" => {
            let key_name_for_sign = &args[2];
            let secret = &args[3];
            Command::Sign(key_name_for_sign.clone(), secret.clone())
        },

        "verify" => {

            let key_name_for_verify = &args[2];
            let secret_msg = &args[3];
            let public_key= &args[4];
            Command::Verify(key_name_for_verify.clone(), secret_msg.clone(), public_key.clone())

        },
        _ => panic!("Invalid Command"),

    };

    match &ordre {

        Command::Generate(name) => {

            std::fs::create_dir_all("Private_key").expect("Error creating the Private Folder");
            std::fs::create_dir_all("Public_key").expect("Error creating the Public Folder");

            // take a generator and generate a random private keys
            let mut generator_random_in_generate = OsRng;
            let key_generate_for_generate = SigningKey::generate(&mut generator_random_in_generate);
            let convert_keys_to_bytes = key_generate_for_generate.to_bytes();
            
            let private_key_path = format!("Private_key/{}", name);

            // create a file for the private keys
            std::fs::write(private_key_path, convert_keys_to_bytes).expect("Error creating file in Private folder");


           
            //  extract the public key from the private keys
            let public_key = ed25519_dalek::VerifyingKey::from(&key_generate_for_generate);
            let public_bytes = public_key.to_bytes();

            let public_key_path = format!("Public_key/{}", name);

            std::fs::write(public_key_path, public_bytes).expect("Error creating file in Public folder");


        }

        Command::List => {
    
            // Display all files in the current folder 
            for entry in fs::read_dir("keys").expect("Error oppening and reading the Folder") {
                let files = entry.expect("Illegible entry");
                println!("{:?}", files.file_name());
                }
                
        }
        
        

        Command::Sign(name, msg) => {
            let key_path = format!("Private_key/{}", name);

            // extract private key from path and convert 32 bytes to keys
            let bytes_read = std::fs::read(key_path).expect("Private Key not Found");
            let convert_bytes_to_32: [u8; 32] = bytes_read.try_into().expect("The Key is not 32 bytes long");
            let key_generate_for_sign = SigningKey::from_bytes(&convert_bytes_to_32);
            
            let signature: Signature = key_generate_for_sign.sign(msg.as_bytes());
            println!("the signature is {:}", signature);
        }

        Command::Verify(name, msg, signature ) => {
            let signature_official = &signature.parse().expect("Signature not valid");
            let key_path = format!("Public_key/{}", name);

             // extract public key from path and convert 32 bytes to keys
            let bytes_read = std::fs::read(key_path).expect("Key not Found");
            let convert_bytes_to_32: [u8; 32] = bytes_read.try_into().expect("The Key is not 32 bytes long");
            let public_key = VerifyingKey::from_bytes(&convert_bytes_to_32).expect("Public key not Found");

            
            
            let verification = public_key.verify(msg.as_bytes(), signature_official);

            if verification.is_ok() {
                println!("The signature is Authentic")
            }
            else {
                println!("The Signature is not Authentic")
            }
            

        }
    };

        }
    



