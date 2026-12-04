// The notification owns a bounded helper process so its activation callback can
// open the exact proposal. No repository text is evaluated as AppleScript.
ObjC.import('AppKit');
function run([project,url]) {
  let activated=false;
  ObjC.registerSubclass({name:'WardenNotificationDelegate',protocols:['NSUserNotificationCenterDelegate'],methods:{
    'userNotificationCenter:shouldPresentNotification:':{types:['bool',['id','id']],implementation:()=>true},
    'userNotificationCenter:didActivateNotification:':{types:['void',['id','id']],implementation:()=>{
      $.NSWorkspace.sharedWorkspace.openURL($.NSURL.URLWithString(url));activated=true;
    }}
  }});
  const delegate=$.WardenNotificationDelegate.alloc.init;
  const center=$.NSUserNotificationCenter.defaultUserNotificationCenter;
  center.delegate=delegate;
  const notice=$.NSUserNotification.alloc.init;
  notice.title='Plan Warden · 待审批'; notice.informativeText=project+' 有一项提案等待签名。点击查看。';
  center.deliverNotification(notice);
  const deadline=Date.now()+300000;
  while (!activated && Date.now()<deadline) $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(1));
  center.removeDeliveredNotification(notice);
}
