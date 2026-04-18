require "openssl"
require "securerandom"
require "json"
require "io/console"
require "fileutils"

BASE_DIR = "vaults"

def derive_key(password, salt)
  OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 200_000, 32, "sha256")
end

def vault_path(name)
  File.join(BASE_DIR, name)
end

def config_path(name)
  File.join(vault_path(name), "config.json")
end

def meta_path(name)
  File.join(vault_path(name), "meta.rest")
end

def files_path(name)
  File.join(vault_path(name), "files")
end

#helpers

def ensure_vault_exists(name)
  unless Dir.exist?(vault_path(name))
    puts "Vault not found"
    exit 1
  end
end

def safe_write(path, data)
  tmp = path + ".tmp"
  File.binwrite(tmp, data)
  File.rename(tmp, path)
end

#encryption

def encrypt_and_save(path, key, plaintext)
  cipher = OpenSSL::Cipher.new("aes-256-gcm")
  cipher.encrypt

  iv = SecureRandom.random_bytes(12)
  cipher.key = key
  cipher.iv = iv

  encrypted = cipher.update(plaintext) + cipher.final
  tag = cipher.auth_tag

  safe_write(path, iv + tag + encrypted)
end

def decrypt_file(path, key)
  data = File.binread(path)

  iv = data[0, 12]
  tag = data[12, 16]
  encrypted = data[28..]

  cipher = OpenSSL::Cipher.new("aes-256-gcm")
  cipher.decrypt
  cipher.key = key
  cipher.iv = iv
  cipher.auth_tag = tag

  cipher.update(encrypted) + cipher.final
rescue OpenSSL::Cipher::CipherError
  puts "Decryption failed (wrong password or corrupted data)"
  exit 1
end

#vault

def init_vault(name, password)
  if Dir.exist?(vault_path(name))
    puts "Vault already exists"
    return
  end

  FileUtils.mkdir_p(files_path(name))

  salt = SecureRandom.random_bytes(16)
  File.write(config_path(name), { salt: salt.unpack1("H*") }.to_json)

  key = derive_key(password, salt)
  encrypt_and_save(meta_path(name), key, {}.to_json)

  puts "Vault '#{name}' created."
end

def load_key(name, password)
  ensure_vault_exists(name)

  config = JSON.parse(File.read(config_path(name)))
  salt = [config["salt"]].pack("H*")
  derive_key(password, salt)
end

#file ops

def add_file(name, key, filepath)
  ensure_vault_exists(name)

  unless File.exist?(filepath)
    puts "File not found"
    return
  end

  file_id = SecureRandom.hex(8)
  filename = File.basename(filepath)

  encrypted_file = File.join(files_path(name), "#{file_id}.rest")

  data = File.binread(filepath)
  encrypt_and_save(encrypted_file, key, data)

  meta = JSON.parse(decrypt_file(meta_path(name), key))
  meta[file_id] = { name: filename }

  encrypt_and_save(meta_path(name), key, meta.to_json)

  puts "Added #{filename}"
end

def list_files(name, key)
  ensure_vault_exists(name)

  meta = JSON.parse(decrypt_file(meta_path(name), key))

  if meta.empty?
    puts "Vault is empty"
    return
  end

  meta.each do |id, info|
    puts "#{id} - #{info["name"]}"
  end
end

def extract_file(name, key, file_id)
  ensure_vault_exists(name)

  meta = JSON.parse(decrypt_file(meta_path(name), key))

  info = meta[file_id]
  unless info
    puts "File not found"
    return
  end

  encrypted_file = File.join(files_path(name), "#{file_id}.rest")
  data = decrypt_file(encrypted_file, key)

  File.binwrite(info["name"], data)

  puts "Extracted #{info["name"]}"
end

def delete_file(name, key, file_id)
  ensure_vault_exists(name)

  meta = JSON.parse(decrypt_file(meta_path(name), key))

  unless meta[file_id]
    puts "File not found"
    return
  end

  File.delete(File.join(files_path(name), "#{file_id}.rest")) rescue nil
  meta.delete(file_id)

  encrypt_and_save(meta_path(name), key, meta.to_json)

  puts "Deleted file"
end

#password

def get_password(confirm: false)
  print "Enter password: "
  password = STDIN.noecho(&:gets).chomp
  puts

  if confirm
    print "Confirm password: "
    confirm_pw = STDIN.noecho(&:gets).chomp
    puts

    if password != confirm_pw
      puts "Passwords do not match"
      exit 1
    end
  end

  password
end

#interface

def help
  puts <<~HELP
    Commands:
      init <vault>        Create a vault
      add <vault> <file>  Add file
      list <vault>        List files
      get <vault> <id>    Extract file
      delete <vault> <id> Delete file
  HELP
end

command = ARGV[0]
vault_name = ARGV[1]

if command.nil?
  help
  exit
end

case command
when "init"
  password = get_password(confirm: true)
  init_vault(vault_name, password)

when "add"
  password = get_password
  key = load_key(vault_name, password)
  add_file(vault_name, key, ARGV[2])

when "list"
  password = get_password
  key = load_key(vault_name, password)
  list_files(vault_name, key)

when "get"
  password = get_password
  key = load_key(vault_name, password)
  extract_file(vault_name, key, ARGV[2])

when "delete"
  password = get_password
  key = load_key(vault_name, password)
  delete_file(vault_name, key, ARGV[2])

else
  help
end