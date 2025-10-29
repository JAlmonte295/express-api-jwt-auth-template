const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
  },
  hashedPassword: {
    type: String,
    required: true,
  },
});

const User = mongoose.model('User', userSchema);

// This transform is a security measure. It ensures that whenever a user
// document is converted to JSON (for example, when sent in an API response),
// the `hashedPassword` field is automatically removed. This prevents
// accidentally leaking password hashes to the client.
userSchema.set('toJSON', {
  transform: (document, returnedObject) => {
    delete returnedObject.hashedPassword;
  }
});

module.exports = User;