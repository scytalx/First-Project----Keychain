use std::env;
use rand::rngs::OsRng;
use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer};


enum Command {
        Generate(String),
        List,
        Sign(String, String),
    }

        fn main() {
    let args: Vec<String> = env::args().collect();


    let action = &args[1];


    // verification of the written action and storage in enum
    let ordre= match action.as_str() {
        "Generate" => {
            let key_name_for_generate= &args[2];
            Command::Generate(key_name_for_generate.clone())
        }
        "List" => Command::List,
        "Sign" => {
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

            println!("Key that is Generate is {:?}", key_generate_for_generate);
        }

        Command::List => println!("Listing of keys"),

        Command::Sign(name, msg) => {
            let mut generator_random_in_sign = OsRng;
            let key_generate_for_sign =  SigningKey::generate(&mut generator_random_in_sign);
            
            let signature: Signature = key_generate_for_sign.sign(msg.as_bytes());
            println!("the signature is {:?}", signature);
        }
    };

        }
    



