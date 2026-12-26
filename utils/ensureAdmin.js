const bcrypt = require('bcryptjs');
const User = require('../models/User');

// Creates and maintains the two admin accounts:
// 1. Full admin (default: superadmin / admin0000, or ADMIN_USER / ADMIN_PASS from env)
// 2. Limited read-only admin (admin / 888888)
module.exports = async function ensureAdmin() {
  const envUser = (process.env.ADMIN_USER || '').toLowerCase().trim();
  const envPass = process.env.ADMIN_PASS || '';
  const fullUsername = envUser || 'superadmin';
  const fullPassword = envPass || 'admin0000';
  const limitedUsername = 'admin';
  const limitedPassword = process.env.LIMITED_ADMIN_PASS || '888888';

  // Prefer the full admin with expected username, otherwise the oldest non-limited admin
  let admin = await User.findOne({ role: 'admin', username: fullUsername, adminLevel: { $ne: 'limited' } }).select('+password');
  if (!admin) admin = await User.findOne({ role: 'admin', adminLevel: { $ne: 'limited' } }).sort({ createdAt: 1 }).select('+password');

  if (!admin) {
    admin = await User.create({
      name: 'Administrator',
      username: fullUsername,
      email: `${fullUsername}@theluxuryfit.local`,
      password: await bcrypt.hash(fullPassword, 10),
      role: 'admin',
      adminLevel: 'full',
    });
    console.log(`✔ Full admin account created (username: ${fullUsername})`);
  } else {
    let changed = false;
    if (admin.adminLevel !== 'full') {
      admin.adminLevel = 'full';
      changed = true;
    }
    if (admin.username !== fullUsername) {
      const taken = await User.exists({ username: fullUsername, _id: { $ne: admin._id } });
      if (taken) {
        console.warn(`⚠ ADMIN_USER "${fullUsername}" is already used by another account - admin username not changed`);
      } else {
        if (admin.email === `${admin.username}@theluxuryfit.local` || admin.email === `${limitedUsername}@theluxuryfit.local`) {
          const emailTaken = await User.exists({ email: `${fullUsername}@theluxuryfit.local`, _id: { $ne: admin._id } });
          if (!emailTaken) admin.email = `${fullUsername}@theluxuryfit.local`;
        }
        admin.username = fullUsername;
        changed = true;
      }
    }
    if (!(await bcrypt.compare(fullPassword, admin.password))) {
      admin.password = await bcrypt.hash(fullPassword, 10);
      changed = true;
    }
    if (changed) {
      await admin.save();
      console.log(`✔ Full admin credentials synced (username: ${admin.username})`);
    }
  }

  // Ensure the second (limited read-only) admin account exists
  if (fullUsername !== limitedUsername) {
    let limited = await User.findOne({ role: 'admin', username: limitedUsername }).select('+password');
    if (!limited) {
      const limitedEmail = `${limitedUsername}@theluxuryfit.local`;
      const emailTaken = await User.exists({ email: limitedEmail });
      await User.create({
        name: 'Staff Admin',
        username: limitedUsername,
        email: emailTaken ? `${limitedUsername}-limited@theluxuryfit.local` : limitedEmail,
        password: await bcrypt.hash(limitedPassword, 10),
        role: 'admin',
        adminLevel: 'limited',
      });
      console.log(`✔ Limited admin account created (username: ${limitedUsername})`);
    } else {
      let lChanged = false;
      if (limited.adminLevel !== 'limited') {
        limited.adminLevel = 'limited';
        lChanged = true;
      }
      if (!(await bcrypt.compare(limitedPassword, limited.password))) {
        limited.password = await bcrypt.hash(limitedPassword, 10);
        lChanged = true;
      }
      if (lChanged) {
        await limited.save();
        console.log(`✔ Limited admin credentials synced (username: ${limited.username})`);
      }
    }
  }

  return admin;
};
