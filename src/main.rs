use std::env;
use rand::rngs::OsRng;
use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer};
use std::fs;


enum Command {
        Generate(String),
        List,
        Sign(String, String),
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
        }
        "list" => Command::List,
        "sign" => {
            let key_name_for_sign = &args[2];
            let secret = &args[3];
            Command::Sign(key_name_for_sign.clone(), secret.clone())
        },
        _ => panic!("Invalid Command"),

    };

    match &ordre {

        Command::Generate(name) => {

            // take a generator and generate a random keys
            let mut generator_random_in_generate = OsRng;
            let key_generate_for_generate = SigningKey::generate(&mut generator_random_in_generate);
            let convert_keys_to_bytes = key_generate_for_generate.to_bytes();


            let key_path = format!("keys/{}", name);

            // create a file for the keys
            std::fs::write(key_path, convert_keys_to_bytes);
        }

        Command::List => {
    
            // Display all files in the current folder 
            for entry in fs::read_dir("keys").expect("Error oppening and reading the Folder") {
                let files = entry.expect("Illegible entry");
                println!("{:?}", files.file_name());
                }
                
        }
        
        

        Command::Sign(name, msg) => {
            let key_path = format!("keys/{}", name);

            // create key from key_path and convert in 32 bytes
            let bytes_read = std::fs::read(key_path).expect("Key not Found");
            let convert_bytes_to_32: [u8; 32] = bytes_read.try_into().expect("The Key is not 32 bytes long");
            let key_generate_for_sign = SigningKey::from_bytes(&convert_bytes_to_32);
            
            let signature: Signature = key_generate_for_sign.sign(msg.as_bytes());
            println!("the signature is {:?}", signature);
        }
    };

        }
    



